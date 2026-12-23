//! Tells which values of an SQL statement belong to a secret column, as the PHP package's
//! `SqlValues` does.
//!
//! The statement is read as conditions (`"email"::text ILIKE $1`), assignments and rows. A value
//! is secret when a secret name is anywhere in its condition: in a function, under a cast, as a
//! JSON key, on either side. A value with no name near it is secret when the statement has a
//! secret name at all.

use std::collections::{BTreeMap, HashMap};

use crate::redact::Redactor;

/// Words that start another part of a statement or subquery.
const PARTS: [&str; 17] = [
    "from",
    "where",
    "on",
    "having",
    "set",
    "group",
    "order",
    "join",
    "union",
    "intersect",
    "except",
    "returning",
    "using",
    "update",
    "limit",
    "offset",
    "fetch",
];

/// Words that are no column's name.
const WORDS: [&str; 36] = [
    "like", "ilike", "rlike", "regexp", "similar", "to", "in", "is", "not", "null", "any", "all", "some", "exists",
    "distinct", "as", "by", "asc", "desc", "true", "false", "when", "then", "else", "interval", "escape", "binary",
    "array", "row", "default", "with", "delete", "left", "right", "inner", "outer",
];

/// Whether each value is secret, by its position.
pub(crate) fn secret_values(sql: &str, redactor: &Redactor) -> BTreeMap<usize, bool> {
    let mut reader = Reader {
        redactor,
        scopes: Vec::new(),
        secret: BTreeMap::new(),
        names: HashMap::new(),
        nameless: Vec::new(),
        has_secret_name: false,
    };
    reader.read(sql);
    reader.secret
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Token<'a> {
    /// `?`
    Next,
    /// `$1`, from zero
    Numbered(usize),
    Word(&'a str),
    /// A name in quotes
    Quoted(&'a str),
    /// A string
    Text(&'a str),
    /// One of `( ) , . ;`
    Mark(u8),
}

fn tokens(sql: &str) -> Vec<Token<'_>> {
    let bytes = sql.as_bytes();
    // The end of the run that starts at `from`.
    let run =
        |from: usize, wanted: fn(u8) -> bool| from + bytes[from..].iter().take_while(|&&byte| wanted(byte)).count();
    // Just after the next `end`, or the end of the SQL.
    let after = |from: usize, end: &str| {
        bytes[from..]
            .windows(end.len())
            .position(|window| window == end.as_bytes())
            .map_or(bytes.len(), |at| from + at + end.len())
    };
    let in_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;

    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        let next = bytes.get(at + 1).copied().unwrap_or_default();
        at = match bytes[at] {
            b'\'' => {
                let mut end = after(at + 1, "'");
                while bytes.get(end) == Some(&b'\'') {
                    end = after(end + 1, "'");
                }
                tokens.push(Token::Text(&sql[start..end]));
                end
            }
            quote @ (b'"' | b'`') => {
                let end = after(at + 1, if quote == b'"' { "\"" } else { "`" });
                tokens.push(Token::Quoted(sql[start + 1..end].trim_end_matches(char::from(quote))));
                end
            }
            b'-' if next == b'-' => after(at, "\n"),
            b'/' if next == b'*' => after(at + 2, "*/"),
            // The type of a cast is no column.
            b':' if next == b':' => {
                let from = run(at + 2, |byte| byte == b' ');
                run(from, |byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'"')
                })
            }
            b'$' if next.is_ascii_digit() => {
                let end = run(at + 1, |byte| byte.is_ascii_digit());
                if let Ok(number @ 1..) = sql[start + 1..end].parse::<usize>() {
                    tokens.push(Token::Numbered(number - 1));
                }
                end
            }
            b'$' => {
                let end = run(at + 1, in_word);
                if bytes.get(end) == Some(&b'$') {
                    after(end + 1, &sql[start..=end])
                } else {
                    end
                }
            }
            b'?' => {
                tokens.push(Token::Next);
                at + 1
            }
            mark @ (b'(' | b')' | b',' | b'.' | b';') => {
                tokens.push(Token::Mark(mark));
                at + 1
            }
            byte if byte.is_ascii_digit() => {
                run(at, |byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
            }
            byte if in_word(byte) => {
                let end = run(at, |byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 0x80
                });
                tokens.push(Token::Word(&sql[start..end]));
                end
            }
            _ => at + 1,
        };
    }
    tokens
}

/// The statement itself or an open parenthesis, and its current condition.
#[derive(Default)]
struct Scope {
    statement: bool,
    case: bool,
    /// The columns of an insert, as whether each is secret, and where they are listed.
    columns: Option<Vec<bool>>,
    is_columns: bool,
    takes_columns: bool,
    /// Whether `values` is followed by rows, and whether this is one.
    rows: bool,
    row: bool,
    column: usize,
    /// In the list between `select` and `from`.
    list: bool,
    list_secret: bool,
    between: bool,
    split: bool,
    /// Values of conditions that ended, with whether they had a name.
    ended: Vec<(usize, bool)>,
    secret: bool,
    named: bool,
    last: Option<String>,
    values: Vec<(usize, bool)>,
}

impl Scope {
    /// Starts a condition; the one of a row belongs to the column at its position.
    fn begin(&mut self) {
        let columns = self.columns.as_ref().filter(|_| self.row);
        let column = columns.and_then(|columns| columns.get(self.column)).copied();
        self.secret = column == Some(true);
        self.named = column.is_some();
        self.last = None;
        self.values.clear();
        self.between = false;
    }
}

struct Reader<'a> {
    redactor: &'a Redactor,
    /// The open parentheses, outermost first; the first is the statement itself.
    scopes: Vec<Scope>,
    secret: BTreeMap<usize, bool>,
    /// The names seen, and those given to a secret column with `as`.
    names: HashMap<String, bool>,
    /// Values with no name near them.
    nameless: Vec<usize>,
    has_secret_name: bool,
}

impl Reader<'_> {
    fn read(&mut self, sql: &str) {
        let tokens = tokens(sql);
        // With `$1`, a `?` is PostgreSQL's operator.
        let numbered = tokens.iter().any(|token| matches!(token, Token::Numbered(_)));

        self.scopes.push(Scope {
            statement: true,
            ..Scope::default()
        });
        let mut position = 0;
        for (index, token) in tokens.iter().enumerate() {
            let previous = index.checked_sub(1).map(|index| tokens[index]);
            let next = tokens.get(index + 1).copied();
            let qualifies = next == Some(Token::Mark(b'.'));
            match *token {
                Token::Next if !numbered => {
                    self.value(position);
                    position += 1;
                }
                Token::Numbered(position) => self.value(position),
                Token::Mark(b'(') => self.open(false),
                Token::Mark(b')') => self.close(),
                Token::Mark(b',') => self.comma(),
                Token::Mark(b';') => self.end(),
                Token::Text(text) => self.text(text),
                Token::Quoted(name) if !qualifies => self.name(name),
                Token::Word(word) if !qualifies => self.word(&word.to_lowercase(), previous, next),
                _ => {}
            }
        }
        while !self.scopes.is_empty() {
            self.close();
        }

        if self.has_secret_name {
            for &position in &self.nameless {
                self.secret.insert(position, true);
            }
        }
    }

    /// Runs `change` on the innermost scope. A `)` too many leaves none.
    fn scope<R: Default>(&mut self, change: impl FnOnce(&mut Scope) -> R) -> R {
        self.scopes.last_mut().map(change).unwrap_or_default()
    }

    fn word(&mut self, word: &str, previous: Option<Token<'_>>, next: Option<Token<'_>>) {
        let (statement, case, between) = self.scope(|scope| (scope.statement, scope.case, scope.between));
        let after_distinct = matches!(previous, Some(Token::Word(word)) if word.eq_ignore_ascii_case("distinct"));

        match word {
            _ if previous == Some(Token::Mark(b'.')) => self.name(word),
            "case" => self.open(true),
            "end" if case => self.close(),
            "between" => self.scope(|scope| scope.between = true),
            "and" if between => self.scope(|scope| scope.between = false),
            "and" | "or" | "xor" => {
                if !case {
                    self.scope(|scope| scope.split = true);
                    self.end();
                }
            }
            "select" => {
                self.end();
                self.scope(|scope| {
                    scope.takes_columns = false;
                    scope.statement = true;
                    scope.list = true;
                    // `insert into users (name, email) select ?, ?`
                    scope.row = scope.columns.is_some();
                    scope.column = 0;
                    scope.begin();
                });
            }
            "insert" | "into" => self.scope(|scope| scope.takes_columns = true),
            "values" if statement || previous == Some(Token::Mark(b'(')) => {
                self.end();
                self.scope(|scope| {
                    // `join (values (?, ?)) as t(mail, n)` is a statement too.
                    scope.statement = true;
                    scope.takes_columns = false;
                    scope.rows = true;
                });
            }
            // `is distinct from ?` is a comparison.
            _ if PARTS.contains(&word) && statement && !(word == "from" && after_distinct) => {
                self.end();
                self.scope(|scope| {
                    scope.list = false;
                    scope.row = false;
                    scope.rows = false;
                    scope.takes_columns = false;
                    if word == "on" {
                        scope.columns = None;
                    }
                    scope.begin();
                    scope.named = matches!(word, "limit" | "offset" | "fetch");
                });
            }
            _ if next == Some(Token::Mark(b'(')) || WORDS.contains(&word) || PARTS.contains(&word) => {}
            _ => self.name(word),
        }
    }

    fn name(&mut self, name: &str) {
        let secret = self.is_secret(name);
        self.scope(|scope| {
            if scope.is_columns {
                scope.columns.get_or_insert_default().push(secret);
                return;
            }
            scope.secret |= secret;
            scope.named = true;
            scope.last = Some(name.to_lowercase());
        });
    }

    /// A string in the SQL: it may be a JSON key (`data->>'email'`) or path (`'$."email"'`).
    fn text(&mut self, text: &str) {
        if text.len() > 200 {
            return;
        }
        for key in text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-')) {
            if !key.is_empty() && self.is_secret(key) {
                self.scope(|scope| scope.secret = true);
            }
        }
    }

    fn is_secret(&mut self, name: &str) -> bool {
        let redactor = self.redactor;
        let secret = *self
            .names
            .entry(name.to_lowercase())
            .or_insert_with_key(|name| redactor.sensitive(name));
        self.has_secret_name |= secret;
        secret
    }

    fn value(&mut self, position: usize) {
        self.secret.entry(position).or_insert(false);
        self.scope(|scope| scope.values.push((position, false)));
    }

    fn open(&mut self, case: bool) {
        let mut inner = Scope {
            case,
            ..Scope::default()
        };
        if let Some(outer) = self.scopes.last_mut()
            && !case
        {
            inner.is_columns = std::mem::take(&mut outer.takes_columns);
            inner.row = outer.rows;
            if !inner.is_columns && !outer.row {
                inner.columns.clone_from(&outer.columns);
            }
        }
        inner.begin();
        self.scopes.push(inner);
    }

    /// Ends the current condition and starts the next one.
    fn end(&mut self) {
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        for (position, named) in std::mem::take(&mut scope.values) {
            if scope.secret {
                self.secret.insert(position, true);
            } else {
                scope.ended.push((position, named || scope.named));
            }
        }
        if scope.list && scope.secret {
            scope.list_secret = true;
            // `select lower(email) as contact`: contact is as secret as email.
            if let Some(alias) = scope.last.take() {
                self.names.insert(alias, true);
            }
        }
        scope.begin();
    }

    fn comma(&mut self) {
        let (row, statement) = self.scope(|scope| (scope.row, scope.statement));
        if row || statement {
            self.end();
        }
        if row {
            self.scope(|scope| {
                scope.column += 1;
                scope.begin();
            });
        }
    }

    fn close(&mut self) {
        let (secret, named) = self.scope(|scope| (scope.secret, scope.named));
        self.end();
        let Some(inner) = self.scopes.pop() else {
            return;
        };

        if self.scopes.is_empty() || inner.statement || inner.row {
            let nameless = inner.ended.iter().filter(|(_, named)| !named);
            self.nameless.extend(nameless.map(|(position, _)| *position));
        }
        self.scope(|outer| {
            if inner.is_columns {
                outer.columns = Some(inner.columns.unwrap_or_default());
            } else if inner.statement {
                // `(select email from users limit 1) = ?`
                outer.secret |= inner.list_secret;
                outer.named = true;
            } else if !inner.row {
                // A function, a list or a group: its values belong to the outer condition too.
                outer.values.extend(inner.ended);
                if !inner.split {
                    outer.secret |= secret;
                    outer.named |= named;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each SQL with a mark for each value: `x` is masked, `o` is sent. The same cases as the PHP
    /// package's.
    const STATEMENTS: [(&str, &str); 45] = [
        (r#"select * from "users" where "email" = $1 and "name" = $2"#, "xo"),
        (
            r#"select * from "users" where "email"::text ilike ? and "name"::text ilike ?"#,
            "xo",
        ),
        (
            r#"select * from "users" where "email"::text not ilike ? or "name" not ilike ?"#,
            "xo",
        ),
        ("select * from users where lower(email) = ? and lower(name) = ?", "xo"),
        (
            "select * from users where lower(trim(both from coalesce(u.email, ?))) = lower(?)",
            "xx",
        ),
        (
            "select * from users where email between ? and ? and id between ? and ?",
            "xxoo",
        ),
        ("select * from users where phone not between ? and ? and id = ?", "xxo"),
        (
            r#"select * from users where "data"->>'email' = ? and "data"->>'city' = ?"#,
            "xo",
        ),
        (
            r#"select * from users where json_unquote(json_extract(`data`, '$."contact"."email"')) = ? and json_extract(`data`, '$."city"') = ?"#,
            "xo",
        ),
        (
            "select * from users where data #>> '{contact,email}' = ? and id = ?",
            "xo",
        ),
        (
            "select * from users where data ? 'city' and email = $1 and id = $2",
            "xo",
        ),
        ("select * from users where id = $2 and email = $1", "xo"),
        ("select * from users where id = $1 or email = $1", "x"),
        ("select * from users where ? = email and ? = id", "xo"),
        (
            "select * from users where email is distinct from ? and id is distinct from ?",
            "xo",
        ),
        ("select * from users where email in (?, ?) and id in (?, ?)", "xxoo"),
        ("select * from users where email = any(?) and id = any(?::int[])", "xo"),
        ("select * from users where email = any(array[?, ?]) and id = ?", "xxo"),
        ("select * from users where (id, email) = (?, ?) and name = ?", "xxo"),
        (
            "select * from users where ((id = ? or email = ?) and (name = ?)) and not (phone = ?)",
            "oxox",
        ),
        (
            r#"select * from users where (to_tsvector('english', "email")) @@ plainto_tsquery('english', ?) and id = ?"#,
            "xo",
        ),
        (
            "select * from users where match (`email`) against (? in boolean mode) and id = ?",
            "xo",
        ),
        (
            r#"select * from "a" inner join "users" as "u" on "u"."id" = "a"."user_id" and "u"."email" = ? where "a"."id" = ?"#,
            "xo",
        ),
        (
            "select * from users where id in (select user_id from logins where phone = ? and ip = ?) and name = ?",
            "xoo",
        ),
        (
            "select * from users where (select email from logins where id = ? limit 1) = ? and name = ?",
            "oxo",
        ),
        (
            "select * from users where email in (select contact from logins where ip = ?)",
            "o",
        ),
        (
            "select * from (select lower(email) as contact, name from users) as t where contact = ? and name = ?",
            "xo",
        ),
        (
            "select phone as p, count(*) as c from users group by phone having p = ? and c > ?",
            "xo",
        ),
        (r#"insert into "users" ("name", "email") values (?, ?), (?, ?)"#, "oxox"),
        (
            "insert into users (id, email, name) values (default, lower(?), ?), (coalesce(?, ?), ?, now())",
            "xooox",
        ),
        ("insert into users set email = lower(?), name = ?", "xo"),
        (
            "insert into users (name, email) select ?, ? from logins where id = ?",
            "oxo",
        ),
        ("insert into users values (?, ?)", "oo"),
        (
            r#"insert into "users" ("email", "name") values (?, ?) on conflict ("email") do update set "name" = ?, "email" = ?"#,
            "xoox",
        ),
        (
            "insert into `users` (`email`, `name`) values (?, ?) on duplicate key update `name` = values(`name`), `email` = ?",
            "xox",
        ),
        (r#"update "users" set "email" = ?, "name" = ? where "id" = ?"#, "xoo"),
        (
            "update users set email = case when id = ? and name = ? then ? else ? end, name = ? where id = ?",
            "xxxxoo",
        ),
        (
            "update users set email = v.email from (values (?, ?)) as v(id, email) where users.id = v.id and users.name = ?",
            "xxo",
        ),
        (
            "select p.* from people p join (values (?, 1)) as t(mail, n) on t.mail = p.email",
            "x",
        ),
        ("select ?, email from users where id = ? limit ?", "xoo"),
        (
            "select * from users /* why? */ where note = 'what? ''email?''' and email = ? -- ok?\n and id = ?",
            "xo",
        ),
        (r#"select * from "email_logs" where "email_logs"."id" = ?"#, "o"),
        ("select * from users where note = $$ email = $9 $$ and id = $1", "o"),
        ("select * from users) where email = ?", "o"),
        ("sélect 'é' where \"é\" = ? and email = ?", "ox"),
    ];

    #[test]
    fn a_value_is_secret_wherever_the_secret_column_is() {
        let redactor = Redactor::new(&["*email*".into(), "*phone*".into()]);
        for (sql, expected) in STATEMENTS {
            let marks: String = secret_values(sql, &redactor)
                .values()
                .map(|&secret| if secret { 'x' } else { 'o' })
                .collect();
            assert_eq!(marks, expected, "{sql}");
        }
    }
}
