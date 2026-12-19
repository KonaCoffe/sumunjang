//! 그룹 규칙 조건식.
//!
//! ```text
//! dept == "개발" and "vpn" in roles
//! role == "guest" and guest_until >= today()
//! not (status in ["leave", "retired"])
//! ```
//!
//! 문법
//! ```text
//! expr    := or
//! or      := and (("or" | "||") and)*
//! and     := unary (("and" | "&&") unary)*
//! unary   := ("not" | "!") unary | cmp
//! cmp     := value (op value)?      op := == != < <= > >= in "not in"
//! value   := 문자열 | 숫자 | true | false | 이름 | 함수(인자, …) | [값, …] | ( expr )
//! ```
//! - 이름: `sub`, `email`, `roles`, `groups`, `active`는 내장 값이고, 나머지는 사용자 속성(`attributes`)이다.
//!   `attributes.부서`처럼 앞에 `attributes.`를 붙여도 된다. 없는 속성은 빈 값(null)이다.
//! - 목록과 값을 `==`로 비교하면 포함 여부다(`roles == "admin"`은 `"admin" in roles`와 같다).
//! - `<`, `<=`, `>`, `>=`는 숫자끼리, 또는 날짜끼리(`YYYY-MM-DD`로 시작하는 문자열 포함) 비교한다.
//! - 함수: `today()`(평가 기준일), `date("2026-12-31")`.
//! - 위치는 모두 **문자 단위**(유니코드 스칼라) 0부터의 `[start, end)`다.

use chrono::NaiveDate;
use serde::Serialize;
use serde_json::Value as Json;
use std::collections::BTreeMap;

/// 조건식 오류와 위치.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExprError {
    pub message: String,
    /// 문자 단위 시작 위치(포함).
    pub start: usize,
    /// 문자 단위 끝 위치(제외).
    pub end: usize,
}

impl std::fmt::Display for ExprError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}번째 글자: {}", self.start + 1, self.message)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(String),
    Num(f64),
    Ident(String),
    And,
    Or,
    Not,
    In,
    True,
    False,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    End,
}

impl Tok {
    fn describe(&self) -> String {
        match self {
            Tok::Str(s) => format!("문자열 \"{s}\""),
            Tok::Num(n) => format!("숫자 {n}"),
            Tok::Ident(s) => format!("'{s}'"),
            Tok::End => "식의 끝".into(),
            Tok::And => "'and'".into(),
            Tok::Or => "'or'".into(),
            Tok::Not => "'not'".into(),
            Tok::In => "'in'".into(),
            Tok::True => "'true'".into(),
            Tok::False => "'false'".into(),
            Tok::Eq => "'=='".into(),
            Tok::Ne => "'!='".into(),
            Tok::Lt => "'<'".into(),
            Tok::Le => "'<='".into(),
            Tok::Gt => "'>'".into(),
            Tok::Ge => "'>='".into(),
            Tok::LParen => "'('".into(),
            Tok::RParen => "')'".into(),
            Tok::LBracket => "'['".into(),
            Tok::RBracket => "']'".into(),
            Tok::Comma => "','".into(),
        }
    }
}

#[derive(Debug, Clone)]
struct Spanned {
    tok: Tok,
    start: usize,
    end: usize,
}

fn err(message: impl Into<String>, start: usize, end: usize) -> ExprError {
    ExprError { message: message.into(), start, end: end.max(start + 1) }
}

fn lex(src: &str) -> Result<Vec<Spanned>, ExprError> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let start = i;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let two = |a: char, b: char| c == a && chars.get(i + 1) == Some(&b);
        let tok = if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            loop {
                match chars.get(i) {
                    None => return Err(err("닫는 따옴표가 없습니다", start, chars.len())),
                    Some('\\') => {
                        match chars.get(i + 1) {
                            Some(&e @ ('"' | '\'' | '\\')) => s.push(e),
                            Some('n') => s.push('\n'),
                            Some(other) => {
                                return Err(err(format!("알 수 없는 escape '\\{other}'"), i, i + 2));
                            }
                            None => return Err(err("닫는 따옴표가 없습니다", start, chars.len())),
                        }
                        i += 2;
                    }
                    Some(&ch) if ch == quote => {
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        s.push(ch);
                        i += 1;
                    }
                }
            }
            Tok::Str(s)
        } else if c.is_ascii_digit() || (c == '-' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            match text.parse::<f64>() {
                Ok(n) => Tok::Num(n),
                Err(_) => return Err(err(format!("숫자 형식이 아닙니다: {text}"), start, i)),
            }
        } else if c.is_alphabetic() || c == '_' {
            i += 1;
            while i < chars.len() && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '.' | '-')) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            match word.as_str() {
                "and" | "AND" => Tok::And,
                "or" | "OR" => Tok::Or,
                "not" | "NOT" => Tok::Not,
                "in" | "IN" => Tok::In,
                "true" => Tok::True,
                "false" => Tok::False,
                _ => Tok::Ident(word),
            }
        } else if two('=', '=') {
            i += 2;
            Tok::Eq
        } else if two('!', '=') {
            i += 2;
            Tok::Ne
        } else if two('<', '=') {
            i += 2;
            Tok::Le
        } else if two('>', '=') {
            i += 2;
            Tok::Ge
        } else if two('&', '&') {
            i += 2;
            Tok::And
        } else if two('|', '|') {
            i += 2;
            Tok::Or
        } else {
            i += 1;
            match c {
                '<' => Tok::Lt,
                '>' => Tok::Gt,
                '!' => Tok::Not,
                '(' => Tok::LParen,
                ')' => Tok::RParen,
                '[' => Tok::LBracket,
                ']' => Tok::RBracket,
                ',' => Tok::Comma,
                '=' => return Err(err("'='는 비교가 아닙니다. '=='를 쓰세요", start, i)),
                _ => return Err(err(format!("쓸 수 없는 문자 '{c}'"), start, i)),
            }
        };
        out.push(Spanned { tok, start, end: i });
    }
    out.push(Spanned { tok: Tok::End, start: chars.len(), end: chars.len() });
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
}

#[derive(Debug, Clone)]
enum Node {
    Or(Box<Node>, Box<Node>),
    And(Box<Node>, Box<Node>),
    Not(Box<Node>),
    Cmp { op: CmpOp, l: Box<Node>, r: Box<Node>, start: usize, end: usize },
    Lit(Value),
    Var { name: String, start: usize, end: usize },
    Call { name: String, args: Vec<Node>, start: usize, end: usize },
    List(Vec<Node>),
}

/// 파싱한 조건식.
#[derive(Debug, Clone)]
pub struct Expr {
    root: Node,
    source: String,
}

struct Parser {
    toks: Vec<Spanned>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Spanned {
        &self.toks[self.pos]
    }
    fn next(&mut self) -> Spanned {
        let t = self.toks[self.pos].clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, want: Tok, what: &str) -> Result<Spanned, ExprError> {
        let t = self.next();
        if t.tok == want {
            Ok(t)
        } else {
            Err(err(format!("{what}가 필요한데 {}이(가) 왔습니다", t.tok.describe()), t.start, t.end))
        }
    }

    fn or(&mut self) -> Result<Node, ExprError> {
        let mut l = self.and()?;
        while self.peek().tok == Tok::Or {
            self.next();
            let r = self.and()?;
            l = Node::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn and(&mut self) -> Result<Node, ExprError> {
        let mut l = self.unary()?;
        while self.peek().tok == Tok::And {
            self.next();
            let r = self.unary()?;
            l = Node::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn unary(&mut self) -> Result<Node, ExprError> {
        if self.peek().tok == Tok::Not {
            self.next();
            return Ok(Node::Not(Box::new(self.unary()?)));
        }
        self.cmp()
    }

    fn cmp(&mut self) -> Result<Node, ExprError> {
        let start = self.peek().start;
        let l = self.value()?;
        let op = match self.peek().tok {
            Tok::Eq => CmpOp::Eq,
            Tok::Ne => CmpOp::Ne,
            Tok::Lt => CmpOp::Lt,
            Tok::Le => CmpOp::Le,
            Tok::Gt => CmpOp::Gt,
            Tok::Ge => CmpOp::Ge,
            Tok::In => CmpOp::In,
            Tok::Not if self.toks.get(self.pos + 1).map(|t| &t.tok) == Some(&Tok::In) => {
                self.next();
                CmpOp::NotIn
            }
            _ => return Ok(l),
        };
        self.next();
        let r = self.value()?;
        let end = self.toks[self.pos.saturating_sub(1)].end;
        Ok(Node::Cmp { op, l: Box::new(l), r: Box::new(r), start, end })
    }

    fn value(&mut self) -> Result<Node, ExprError> {
        let t = self.next();
        match t.tok {
            Tok::Str(s) => Ok(Node::Lit(Value::Str(s))),
            Tok::Num(n) => Ok(Node::Lit(Value::Num(n))),
            Tok::True => Ok(Node::Lit(Value::Bool(true))),
            Tok::False => Ok(Node::Lit(Value::Bool(false))),
            Tok::LParen => {
                let e = self.or()?;
                self.expect(Tok::RParen, "닫는 ')'")?;
                Ok(e)
            }
            Tok::LBracket => {
                let mut items = Vec::new();
                if self.peek().tok == Tok::RBracket {
                    self.next();
                    return Ok(Node::List(items));
                }
                loop {
                    items.push(self.value()?);
                    let sep = self.next();
                    match sep.tok {
                        Tok::Comma => continue,
                        Tok::RBracket => break,
                        other => {
                            return Err(err(
                                format!("목록에는 ',' 또는 ']'가 와야 하는데 {}이(가) 왔습니다", other.describe()),
                                sep.start,
                                sep.end,
                            ))
                        }
                    }
                }
                Ok(Node::List(items))
            }
            Tok::Ident(name) => {
                if self.peek().tok == Tok::LParen {
                    self.next();
                    let mut args = Vec::new();
                    if self.peek().tok != Tok::RParen {
                        loop {
                            args.push(self.value()?);
                            if self.peek().tok == Tok::Comma {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    let close = self.expect(Tok::RParen, "닫는 ')'")?;
                    check_call(&name, &args, t.start, close.end)?;
                    return Ok(Node::Call { name, args, start: t.start, end: close.end });
                }
                Ok(Node::Var { name, start: t.start, end: t.end })
            }
            Tok::End => Err(err("식이 끝났는데 값이 더 필요합니다", t.start, t.end)),
            other => Err(err(format!("여기에는 값이 와야 하는데 {}이(가) 왔습니다", other.describe()), t.start, t.end)),
        }
    }
}

fn check_call(name: &str, args: &[Node], start: usize, end: usize) -> Result<(), ExprError> {
    match (name, args) {
        ("today", []) => Ok(()),
        ("date", [Node::Lit(Value::Str(s))]) => parse_date(s)
            .map(|_| ())
            .ok_or_else(|| err(format!("날짜 형식이 아닙니다: \"{s}\" (YYYY-MM-DD)"), start, end)),
        ("date", [_]) => Ok(()),
        ("today", _) => Err(err("today()는 인자를 받지 않습니다", start, end)),
        ("date", _) => Err(err("date()는 인자를 하나 받습니다", start, end)),
        _ => Err(err(format!("알 수 없는 함수 '{name}' (쓸 수 있는 함수: today, date)"), start, end)),
    }
}

/// 평가 중 값.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Date(NaiveDate),
    List(Vec<Value>),
}

impl Value {
    fn from_json(v: &Json) -> Value {
        match v {
            Json::Null | Json::Object(_) => Value::Null,
            Json::Bool(b) => Value::Bool(*b),
            Json::Number(n) => n.as_f64().map(Value::Num).unwrap_or(Value::Null),
            Json::String(s) => Value::Str(s.clone()),
            Json::Array(a) => Value::List(a.iter().map(Value::from_json).collect()),
        }
    }

    fn as_date(&self) -> Option<NaiveDate> {
        match self {
            Value::Date(d) => Some(*d),
            Value::Str(s) => parse_date(s),
            _ => None,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "빈 값",
            Value::Bool(_) => "참/거짓",
            Value::Num(_) => "숫자",
            Value::Str(_) => "문자열",
            Value::Date(_) => "날짜",
            Value::List(_) => "목록",
        }
    }
}

/// `YYYY-MM-DD`로 시작하는 문자열(RFC 3339 시각 포함)을 날짜로 읽는다.
pub fn parse_date(s: &str) -> Option<NaiveDate> {
    let head = s.get(..10)?;
    NaiveDate::parse_from_str(head, "%Y-%m-%d").ok()
}

fn scalar_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, _) | (_, Value::Null) => false,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Num(x), Value::Num(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Date(_), _) | (_, Value::Date(_)) => a.as_date().is_some() && a.as_date() == b.as_date(),
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| scalar_eq(p, q)),
        _ => false,
    }
}

/// 평가 대상(사용자 하나).
pub struct Subject<'a> {
    pub sub: &'a str,
    pub email: &'a str,
    pub roles: &'a [String],
    pub groups: &'a [String],
    pub active: bool,
    pub attributes: &'a BTreeMap<String, Json>,
    /// `today()`의 값.
    pub today: NaiveDate,
}

impl Subject<'_> {
    fn lookup(&self, name: &str) -> Value {
        let strs = |v: &[String]| Value::List(v.iter().cloned().map(Value::Str).collect());
        match name {
            "sub" => Value::Str(self.sub.into()),
            "email" => Value::Str(self.email.into()),
            "roles" => strs(self.roles),
            "groups" => strs(self.groups),
            "active" => Value::Bool(self.active),
            _ => {
                let key = name.strip_prefix("attributes.").unwrap_or(name);
                self.attributes.get(key).map(Value::from_json).unwrap_or(Value::Null)
            }
        }
    }
}

impl Expr {
    pub fn parse(src: &str) -> Result<Expr, ExprError> {
        if src.trim().is_empty() {
            return Err(err("조건식이 비어 있습니다", 0, 1));
        }
        let mut p = Parser { toks: lex(src)?, pos: 0 };
        let root = p.or()?;
        let t = p.peek().clone();
        if t.tok != Tok::End {
            return Err(err(
                format!("식이 끝나야 하는데 {}이(가) 있습니다. 'and'나 'or'가 빠졌나요?", t.tok.describe()),
                t.start,
                t.end,
            ));
        }
        Ok(Expr { root, source: src.into() })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// 식에 쓰인 이름(속성, 내장 값). 콘솔이 "사용한 속성"을 보여 줄 때 쓴다.
    pub fn identifiers(&self) -> Vec<String> {
        fn walk(n: &Node, out: &mut Vec<String>) {
            match n {
                Node::Or(a, b) | Node::And(a, b) => {
                    walk(a, out);
                    walk(b, out);
                }
                Node::Not(a) => walk(a, out),
                Node::Cmp { l, r, .. } => {
                    walk(l, out);
                    walk(r, out);
                }
                Node::Var { name, .. } => out.push(name.strip_prefix("attributes.").unwrap_or(name).to_string()),
                Node::Call { args, .. } | Node::List(args) => args.iter().for_each(|a| walk(a, out)),
                Node::Lit(_) => {}
            }
        }
        let mut out = Vec::new();
        walk(&self.root, &mut out);
        out.sort();
        out.dedup();
        out
    }

    /// 평가. 형이 맞지 않으면 오류와 위치를 돌려준다(그룹 소속 계산에서는 "소속 아님"으로 본다).
    pub fn eval(&self, s: &Subject) -> Result<bool, ExprError> {
        as_bool(&self.root, s)
    }
}

fn span(n: &Node) -> (usize, usize) {
    match n {
        Node::Cmp { start, end, .. } | Node::Var { start, end, .. } | Node::Call { start, end, .. } => (*start, *end),
        Node::Lit(_) | Node::List(_) | Node::Or(..) | Node::And(..) | Node::Not(_) => (0, 0),
    }
}

fn as_bool(n: &Node, s: &Subject) -> Result<bool, ExprError> {
    match eval(n, s)? {
        Value::Bool(b) => Ok(b),
        // 없는 속성을 그대로 조건으로 쓰면 거짓으로 본다.
        Value::Null => Ok(false),
        other => {
            let (a, b) = span(n);
            Err(err(format!("참/거짓이 와야 하는데 {}입니다", other.type_name()), a, b))
        }
    }
}

fn eval(n: &Node, s: &Subject) -> Result<Value, ExprError> {
    Ok(match n {
        Node::Lit(v) => v.clone(),
        Node::Var { name, .. } => s.lookup(name),
        Node::List(items) => Value::List(items.iter().map(|i| eval(i, s)).collect::<Result<_, _>>()?),
        Node::Call { name, args, start, end } => match name.as_str() {
            "today" => Value::Date(s.today),
            _ => {
                let v = eval(&args[0], s)?;
                match v.as_date() {
                    Some(d) => Value::Date(d),
                    None if v == Value::Null => Value::Null,
                    None => return Err(err("date()에 날짜가 아닌 값이 들어왔습니다", *start, *end)),
                }
            }
        },
        Node::Not(a) => Value::Bool(!as_bool(a, s)?),
        Node::And(a, b) => Value::Bool(as_bool(a, s)? && as_bool(b, s)?),
        Node::Or(a, b) => Value::Bool(as_bool(a, s)? || as_bool(b, s)?),
        Node::Cmp { op, l, r, start, end } => {
            let (a, b) = (eval(l, s)?, eval(r, s)?);
            Value::Bool(match op {
                CmpOp::Eq => equal(&a, &b),
                CmpOp::Ne => !equal(&a, &b),
                CmpOp::In => contains(&b, &a, *start, *end)?,
                CmpOp::NotIn => !contains(&b, &a, *start, *end)?,
                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                    let ord = match (&a, &b) {
                        (Value::Null, _) | (_, Value::Null) => None,
                        (Value::Num(x), Value::Num(y)) => x.partial_cmp(y),
                        _ => match (a.as_date(), b.as_date()) {
                            (Some(x), Some(y)) => Some(x.cmp(&y)),
                            _ => {
                                return Err(err(
                                    format!("{}와(과) {}는 크기를 비교할 수 없습니다", a.type_name(), b.type_name()),
                                    *start,
                                    *end,
                                ))
                            }
                        },
                    };
                    match ord {
                        None => false,
                        Some(o) => match op {
                            CmpOp::Lt => o.is_lt(),
                            CmpOp::Le => o.is_le(),
                            CmpOp::Gt => o.is_gt(),
                            _ => o.is_ge(),
                        },
                    }
                }
            })
        }
    })
}

fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::List(items), x) | (x, Value::List(items)) if !matches!(x, Value::List(_)) => {
            items.iter().any(|i| scalar_eq(i, x))
        }
        _ => scalar_eq(a, b),
    }
}

fn contains(haystack: &Value, needle: &Value, start: usize, end: usize) -> Result<bool, ExprError> {
    Ok(match haystack {
        Value::Null => false,
        Value::List(items) => items.iter().any(|i| scalar_eq(i, needle)),
        Value::Str(h) => match needle {
            Value::Str(n) => h.contains(n.as_str()),
            Value::Null => false,
            other => return Err(err(format!("문자열 안에서 {}을(를) 찾을 수 없습니다", other.type_name()), start, end)),
        },
        other => return Err(err(format!("'in' 오른쪽에는 목록이나 문자열이 와야 하는데 {}입니다", other.type_name()), start, end)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn subject<'a>(attrs: &'a BTreeMap<String, Json>, roles: &'a [String], groups: &'a [String]) -> Subject<'a> {
        Subject {
            sub: "u1",
            email: "u1@example.com",
            roles,
            groups,
            active: true,
            attributes: attrs,
            today: NaiveDate::from_ymd_opt(2026, 12, 5).unwrap(),
        }
    }

    fn eval_with(src: &str, attrs: Json) -> Result<bool, ExprError> {
        let attrs: BTreeMap<String, Json> = serde_json::from_value(attrs).unwrap();
        let roles = vec!["vpn".to_string(), "user".to_string()];
        let groups = vec!["eng".to_string()];
        Expr::parse(src)?.eval(&subject(&attrs, &roles, &groups))
    }

    #[test]
    fn evaluates_design_examples() {
        let a = json!({"dept": "개발", "status": "active", "sites": ["home", "office"], "role": "guest", "guest_until": "2026-12-31"});
        assert!(eval_with(r#"dept == "개발" and "vpn" in roles"#, a.clone()).unwrap());
        assert!(eval_with(r#"dept == "개발" and status == "active""#, a.clone()).unwrap());
        assert!(eval_with(r#""home" in sites"#, a.clone()).unwrap());
        assert!(eval_with(r#"role == "guest" and guest_until >= today()"#, a.clone()).unwrap());
        assert!(!eval_with(r#"guest_until < date("2026-01-01")"#, a.clone()).unwrap());
        assert!(eval_with(r#"roles == "vpn""#, a.clone()).unwrap(), "목록 == 값은 포함");
        assert!(eval_with(r#"not (status in ["leave", "retired"])"#, a.clone()).unwrap());
        assert!(eval_with(r#"status not in ["leave"] && "eng" in groups || false"#, a.clone()).unwrap());
        assert!(eval_with(r#"attributes.dept != "영업""#, a.clone()).unwrap());
        assert!(eval_with(r#"email == 'u1@example.com' and sub == "u1" and active"#, a).unwrap());
    }

    #[test]
    fn missing_attribute_is_not_member() {
        assert!(!eval_with(r#"dept == "dev""#, json!({})).unwrap());
        assert!(eval_with(r#"dept != "dev""#, json!({})).unwrap());
        assert!(!eval_with(r#""x" in sites"#, json!({})).unwrap());
        assert!(!eval_with(r#"guest_until >= today()"#, json!({})).unwrap());
        assert!(!eval_with("flag", json!({})).unwrap());
        assert!(eval_with("level >= 3", json!({"level": 4})).unwrap());
    }

    #[test]
    fn parse_errors_have_positions() {
        let e = Expr::parse(r#"dept == "개발" and"#).unwrap_err();
        assert_eq!((e.start, e.end), (16, 17));
        assert!(e.message.contains("끝났"));

        let e = Expr::parse(r#"dept = "dev""#).unwrap_err();
        assert_eq!((e.start, e.end), (5, 6));
        assert!(e.message.contains("=="));

        let e = Expr::parse(r#"dept == "dev"#).unwrap_err();
        assert_eq!(e.start, 8);
        assert!(e.message.contains("따옴표"));

        let e = Expr::parse(r#"부서 == "개발" 역할 == "x""#).unwrap_err();
        assert_eq!((e.start, e.end), (11, 13), "위치는 문자 단위");

        let e = Expr::parse(r#"(dept == "dev""#).unwrap_err();
        assert!(e.message.contains("')'"));

        let e = Expr::parse("now() > 1").unwrap_err();
        assert_eq!((e.start, e.end), (0, 5));
        assert!(e.message.contains("알 수 없는 함수"));

        let e = Expr::parse(r#"d < date("31/12/2026")"#).unwrap_err();
        assert!(e.message.contains("날짜"));

        assert!(Expr::parse("   ").is_err());
        assert!(Expr::parse("a == $").unwrap_err().message.contains("'$'"));
    }

    #[test]
    fn type_errors_are_reported_with_position() {
        let e = eval_with(r#"dept > 3"#, json!({"dept": "dev"})).unwrap_err();
        assert_eq!((e.start, e.end), (0, 8));
        assert!(eval_with(r#""a" in level"#, json!({"level": 3})).is_err());
        assert!(eval_with(r#"dept"#, json!({"dept": "dev"})).is_err());
    }

    #[test]
    fn identifiers_listed() {
        let e = Expr::parse(r#"dept == "dev" and "vpn" in roles and attributes.site == "x" and d < today()"#).unwrap();
        assert_eq!(e.identifiers(), vec!["d", "dept", "roles", "site"]);
    }
}
