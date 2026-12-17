//! What has to be proven before some rules may report.
//!
//! Most rules match a call that is suspicious on sight, and the taint analysis
//! only takes away the ones it can clear. `res.send(`, `redirect(` and
//! `cursor.execute(` are the opposite: every application is full of them and
//! nearly all are right. Their rules match the call and report only when the
//! condition here holds, so an undecided case stays quiet. That is a deliberate
//! exception to this scanner's usual direction, made because a rule that fires
//! on every response is a rule somebody switches off.

use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::Node;

use super::dataflow::{self, Scope, Taint};

/// The condition a rule's match has to meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Request text reaches the page unescaped.
    RequestTextInPage,
    /// Request text decides where the browser is sent.
    RequestTextInRedirect,
    /// Request text is part of the path of a file.
    RequestTextInPath,
    /// Request text is compiled as a template.
    RequestTextInTemplate,
    /// Request text names the key a session value is stored under.
    RequestTextAsKey,
    /// The statement is SQL put together from values that are not constant.
    BuiltSql,
    /// An `ldap3` search filter is put together from values.
    BuiltLdapFilter,
    /// The argument list starts a shell and hands it a value.
    ShellArguments,
    /// The random value becomes a session value or a cookie.
    SessionSecret,
}

/// Rules that report only what their gate proves.
const GATES: &[(&str, Gate)] = &[
    ("js-reflected-xss", Gate::RequestTextInPage),
    ("py-reflected-xss", Gate::RequestTextInPage),
    ("js-open-redirect", Gate::RequestTextInRedirect),
    ("py-open-redirect", Gate::RequestTextInRedirect),
    ("js-path-request", Gate::RequestTextInPath),
    ("py-path-request", Gate::RequestTextInPath),
    ("js-template-injection", Gate::RequestTextInTemplate),
    ("py-template-injection", Gate::RequestTextInTemplate),
    ("py-trust-boundary", Gate::RequestTextAsKey),
    ("js-sql-built", Gate::BuiltSql),
    ("py-sql-built", Gate::BuiltSql),
    ("py-ldap3-filter", Gate::BuiltLdapFilter),
    ("py-shell-arguments", Gate::ShellArguments),
    ("py-random-session", Gate::SessionSecret),
    ("js-random-session", Gate::SessionSecret),
];

pub fn gate(rule_id: &str) -> Option<Gate> {
    GATES
        .iter()
        .find(|(id, _)| *id == rule_id)
        .map(|(_, gate)| *gate)
}

static SQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|replace\s+into|(?:create|drop|alter|truncate)\s+(?:table|database|index|view|user)|where\b.+[=<>]|order\s+by|union\s+select|like\s+')",
    )
    .expect("the SQL pattern compiles")
});

/// Does this text read like SQL?
pub fn looks_like_sql(text: &str) -> bool {
    SQL.is_match(text)
}

/// Whether the gate holds for the match at `offset`, and the taint it proved.
pub fn holds(
    gate: Gate,
    root: Node<'_>,
    content: &str,
    offset: usize,
    cwe: Option<&str>,
) -> Option<Taint> {
    let function = dataflow::enclosing_function(root, offset).unwrap_or(root);
    let judge = Judge {
        content,
        function,
        cwe,
    };
    if gate == Gate::RequestTextAsKey {
        let store = ancestor(root, offset, &["subscript"])?;
        return judge.request_text(store.child_by_field_name("subscript")?);
    }
    if gate == Gate::RequestTextInPage {
        if let Some(returned) = ancestor(root, offset, &["return_statement"])
            .filter(|returned| returned.start_byte() == offset)
        {
            return judge.returned_page(returned);
        }
    }
    let call = dataflow::innermost_call(root, offset)?;
    if !dataflow::names_the_call(call, offset) {
        return None;
    }
    let arguments = dataflow::own_arguments(call);
    let first = arguments.first().copied();
    match gate {
        Gate::RequestTextInPage => {
            if judge.declares_plain_content(call) {
                return None;
            }
            judge.page_text(first?)
        }
        // Express takes an optional status first: `res.redirect(302, url)`.
        Gate::RequestTextInRedirect => arguments
            .iter()
            .filter(|argument| argument.kind() != "keyword_argument")
            .find_map(|argument| judge.redirect_target(*argument)),
        Gate::RequestTextInPath => judge.request_path(first?),
        Gate::RequestTextInTemplate => judge.request_text(first?),
        Gate::BuiltSql => judge.built_sql(first?),
        Gate::BuiltLdapFilter => judge.ldap_filter(&arguments),
        Gate::ShellArguments => judge.shell_arguments(first?),
        Gate::SessionSecret => judge.session_secret(call),
        Gate::RequestTextAsKey => None,
    }
}

fn ancestor<'tree>(root: Node<'tree>, offset: usize, kinds: &[&str]) -> Option<Node<'tree>> {
    let mut node = root.descendant_for_byte_range(offset, offset)?;
    while !kinds.contains(&node.kind()) {
        node = node.parent()?;
    }
    Some(node)
}

struct Judge<'a, 'tree> {
    content: &'a str,
    function: Node<'tree>,
    cwe: Option<&'a str>,
}

impl<'tree> Judge<'_, 'tree> {
    fn text(&self, node: Node<'_>) -> &str {
        &self.content[node.byte_range()]
    }

    /// `Some` when the value is text a request carried, unescaped.
    fn request_text(&self, value: Node<'tree>) -> Option<Taint> {
        let taint = dataflow::classify_expression(
            value,
            self.content,
            Some(self.function),
            self.cwe,
            Scope::strict(),
        );
        matches!(
            taint,
            Taint::Tainted {
                origin: dataflow::Origin::External
            }
        )
        .then_some(taint)
    }

    /// Request text that a browser would read as a page.
    fn page_text(&self, value: Node<'tree>) -> Option<Taint> {
        // Express serializes an object as JSON: `res.send(req.body)`, however
        // the access is written. A bare name is not an object: `body` holds
        // whatever it was bound to.
        if dataflow::is_whole_request_object(value, self.content) {
            return None;
        }
        self.request_text(value)
    }

    /// `return page` in a Flask view.
    fn returned_page(&self, returned: Node<'tree>) -> Option<Taint> {
        if !self.content.contains("flask") || !self.is_view() {
            return None;
        }
        let mut value = returned.named_child(0)?;
        // `return body, 404`
        if matches!(value.kind(), "expression_list" | "tuple") {
            value = value.named_child(0)?;
        }
        self.page_text(value)
    }

    /// Is the enclosing function registered as a route?
    fn is_view(&self) -> bool {
        self.function.parent().is_some_and(|parent| {
            let mut cursor = parent.walk();
            let routed = parent.kind() == "decorated_definition"
                && parent.named_children(&mut cursor).any(|child| {
                    child.kind() == "decorator"
                        && [".route(", ".get(", ".post(", ".put(", ".patch(", ".delete("]
                            .iter()
                            .any(|route| self.text(child).contains(route))
                });
            routed
        })
    }

    /// Does this response say it is something other than HTML?
    fn declares_plain_content(&self, call: Node<'_>) -> bool {
        static PLAIN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"(?i)(?:content_type|mimetype|media_type)\s*=\s*['"](?:text/plain|text/csv|application/)|\.\s*(?:type|contentType)\s*\(\s*['"](?:text|txt|json|csv|text/plain|application/json)['"]|content-type['"]\s*[,:\]]\s*=?\s*['"](?:text/plain|text/csv|application/)"#,
            )
            .expect("the content type pattern compiles")
        });
        // Earlier in the function counts: `res.type("text"); res.send(name)`.
        PLAIN.is_match(&self.content[self.function.start_byte()..call.end_byte()])
    }

    fn request_path(&self, value: Node<'tree>) -> Option<Taint> {
        static CHECKED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"is_relative_to|relative_to\s*\(|commonpath|commonprefix|safe_join|startswith\s*\(|startsWith\s*\(|\.\s*relative\s*\(|(?i:allow(?:ed|list)|whitelist|safelist)|['"]\.\.[/\\]*['"]\s*(?:not\s+)?in\b|(?:includes|indexOf)\s*\(\s*['"]\.\."#,
            )
            .expect("the path check pattern compiles")
        });
        // `path.join(root, req.params.name)` is reported where it is written.
        static JOINED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"(?:^|[^.\w])path\s*\.\s*(?:join|resolve)\s*\([^)]*\b(?:req|request|params|query|body)\b",
            )
            .expect("the joined path pattern compiles")
        });
        let before = &self.content[self.function.start_byte()..value.start_byte()];
        if CHECKED.is_match(before) || JOINED.is_match(before) {
            return None;
        }
        self.request_text(value)
    }

    fn redirect_target(&self, value: Node<'tree>) -> Option<Taint> {
        static CHECKED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"url_has_allowed_host_and_scheme|is_safe_url|is_safe_redirect|\bnetloc\b|\.\s*hostname\b|\.\s*origin\b|(?i:allow(?:ed|list)|whitelist|safelist)|startsWith\s*\(|startswith\s*\("#,
            )
            .expect("the redirect check pattern compiles")
        });
        // A destination somebody checks is a different question, and whether
        // the check is right is not visible from here.
        if CHECKED.is_match(&self.content[self.function.start_byte()..value.start_byte()]) {
            return None;
        }
        self.chosen_destination(value, 0)
    }

    /// The front of an address names the host, so only the front matters:
    /// `` `${base}/?${req.query.q}` `` goes wherever `base` says.
    fn chosen_destination(&self, value: Node<'tree>, depth: usize) -> Option<Taint> {
        if depth > 4 || self.starts_on_this_site(value, 0) {
            return None;
        }
        match value.kind() {
            "binary_operator" | "binary_expression"
                if value
                    .child_by_field_name("operator")
                    .is_some_and(|operator| self.text(operator) == "+") =>
            {
                let left = value.child_by_field_name("left")?;
                // `"" + url`, `"//" + host`: nothing fixed yet.
                if matches!(left.kind(), "string" | "template_string")
                    && !dataflow::has_substitution(left)
                {
                    return self.request_text(value);
                }
                self.chosen_destination(left, depth + 1)
            }
            "template_string" | "string" => match dataflow::leading_substitution(value) {
                Some(first) => self.chosen_destination(first, depth + 1),
                None => self.request_text(value),
            },
            "identifier" => {
                let bindings = self.bindings(value);
                if bindings.is_empty() {
                    return self.request_text(value);
                }
                // The whole name first, so that an overwrite still counts.
                self.request_text(value)?;
                bindings
                    .iter()
                    .find_map(|binding| self.chosen_destination(binding.value, depth + 1))
            }
            _ => self.request_text(value),
        }
    }

    /// Does a literal at the front already fix the host?
    ///
    /// `"/users/" + id` stays here, and `"https://example.com/" + path` goes
    /// where the author chose.
    fn starts_on_this_site(&self, value: Node<'tree>, depth: usize) -> bool {
        static FIXED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"^[rbufRBUF]*['"`]+(?:/[^/\\'"`]|/?[?#]|https?://[A-Za-z0-9.-]+(?::\d+)?[/?#])"#,
            )
            .expect("the fixed destination pattern compiles")
        });
        if depth > 4 {
            return false;
        }
        match value.kind() {
            "string" | "template_string" | "concatenated_string" => {
                FIXED.is_match(self.text(value))
            }
            "binary_operator" | "binary_expression" => value
                .child_by_field_name("left")
                .is_some_and(|left| self.starts_on_this_site(left, depth + 1)),
            "parenthesized_expression" => value
                .named_child(0)
                .is_some_and(|inner| self.starts_on_this_site(inner, depth + 1)),
            "identifier" => {
                let bindings = self.bindings(value);
                !bindings.is_empty()
                    && bindings
                        .iter()
                        .all(|binding| self.starts_on_this_site(binding.value, depth + 1))
            }
            // `"/users/{}".format(id)`
            "call" | "call_expression" => value
                .child_by_field_name("function")
                .and_then(|callee| callee.child_by_field_name("object"))
                .is_some_and(|object| self.starts_on_this_site(object, depth + 1)),
            _ => false,
        }
    }

    fn bindings(&self, name: Node<'tree>) -> Vec<dataflow::Binding<'tree>> {
        dataflow::bindings_of(
            self.function,
            self.content,
            self.text(name),
            None,
            name.start_byte(),
        )
    }

    /// The expressions a statement argument is made of: itself, what its name
    /// was assigned, and the argument of a `text(...)` wrapper.
    fn sources(&self, value: Node<'tree>) -> Vec<Node<'tree>> {
        let mut found = Vec::new();
        let mut pending = vec![(value, 0)];
        while let Some((node, depth)) = pending.pop() {
            if depth > 4 {
                continue;
            }
            match node.kind() {
                "identifier" => pending.extend(
                    self.bindings(node)
                        .into_iter()
                        .map(|binding| (binding.value, depth + 1)),
                ),
                "parenthesized_expression" | "await" | "await_expression" => {
                    pending.extend(node.named_child(0).map(|inner| (inner, depth + 1)));
                }
                "call" | "call_expression"
                    if node.child_by_field_name("function").is_some_and(|callee| {
                        matches!(self.text(callee), "text" | "sa.text" | "sqlalchemy.text")
                    }) =>
                {
                    pending.extend(
                        dataflow::own_arguments(node)
                            .into_iter()
                            .map(|inner| (inner, depth + 1)),
                    );
                }
                _ => found.push(node),
            }
        }
        found
    }

    fn built_sql(&self, statement: Node<'tree>) -> Option<Taint> {
        // Only strings: `select(User).where(...)` is an expression the library
        // turns into SQL with its values bound.
        let mut parts = self.sources(statement);
        parts.retain(|part| match part.kind() {
            "binary_operator" | "binary_expression" => true,
            "template_string" | "string" | "concatenated_string" => true,
            "call" | "call_expression" => {
                part.child_by_field_name("function").is_some_and(|callee| {
                    let callee = self.text(callee);
                    [".format", ".join", ".concat", ".replace"]
                        .iter()
                        .any(|method| callee.ends_with(method))
                })
            }
            _ => false,
        });
        if !parts.iter().any(|part| looks_like_sql(self.text(*part))) {
            return None;
        }
        let taint = dataflow::classify_expression(
            statement,
            self.content,
            Some(self.function),
            self.cwe,
            Scope::default(),
        );
        // Table names held in constants are the usual reason to assemble SQL,
        // so an undecided value is left alone and a parameter is not.
        matches!(
            taint,
            Taint::Tainted { .. } | Taint::SanitizedElsewhere { .. }
        )
        .then_some(taint)
    }

    /// `connection.search(base, filter)`, where `.search` is also what regular
    /// expressions and web clients call theirs, so the library has to be there.
    fn ldap_filter(&self, arguments: &[Node<'tree>]) -> Option<Taint> {
        if !self.content.contains("ldap3") {
            return None;
        }
        let named = arguments.iter().find(|argument| {
            argument
                .child_by_field_name("name")
                .is_some_and(|name| self.text(name) == "search_filter")
        });
        let filter = *named.or_else(|| {
            arguments
                .get(1)
                .filter(|argument| argument.kind() != "keyword_argument")
        })?;
        let taint = dataflow::classify_expression(
            filter,
            self.content,
            Some(self.function),
            self.cwe,
            Scope::default(),
        );
        matches!(taint, Taint::Tainted { .. }).then_some(taint)
    }

    /// `["sh", "-c", command]`, written in place or collected in a variable.
    fn shell_arguments(&self, arguments: Node<'tree>) -> Option<Taint> {
        static SHELL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"^['"](?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)['"]$"#,
            )
            .expect("the shell pattern compiles")
        });
        static COMMAND: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"^['"](?:-[a-z]*c|/[cC]|-Command)['"]$"#)
                .expect("the shell flag pattern compiles")
        });
        let mut items = Vec::new();
        for part in self.sources(arguments) {
            if matches!(part.kind(), "list" | "tuple" | "array") {
                let mut cursor = part.walk();
                items.extend(part.named_children(&mut cursor));
            } else {
                items.push(part);
            }
        }
        let says = |pattern: &Regex| items.iter().any(|item| pattern.is_match(self.text(*item)));
        if !says(&SHELL) || !says(&COMMAND) {
            return None;
        }
        items.into_iter().find_map(|item| {
            let taint = dataflow::classify_expression(
                item,
                self.content,
                Some(self.function),
                self.cwe,
                Scope::default(),
            );
            matches!(taint, Taint::Tainted { .. }).then_some(taint)
        })
    }

    /// Does the generated value end up identifying a session?
    fn session_secret(&self, call: Node<'tree>) -> Option<Taint> {
        // The name it was assigned to, through any wrappers: `str(random())`.
        let mut node = call;
        let name = loop {
            node = node.parent()?;
            if let Some(target) = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("name"))
                .filter(|_| {
                    matches!(
                        node.kind(),
                        "assignment" | "assignment_expression" | "variable_declarator"
                    )
                })
            {
                break self.text(target);
            }
            if matches!(
                node.kind(),
                "block" | "statement_block" | "module" | "program"
            ) {
                return None;
            }
        };
        if !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
        {
            return None;
        }
        let name = regex::escape(name);
        // Stored in something called a session, or sent as a cookie.
        let stored = Regex::new(&format!(
            r"(?i)\b\w*session\w*\s*(?:\[[^\]\n]*\]|\.\s*\w+)\s*=\s*(?-i:{name})\b|\b(?:set_cookie|cookie)\s*\([^)\n]*,\s*(?-i:{name})\b"
        ))
        .ok()?;
        stored
            .is_match(&self.content[call.end_byte()..self.function.end_byte()])
            .then_some(Taint::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the page gate proved about the value `res.send` was given.
    fn page_gate(source: &str) -> Option<Taint> {
        page_gate_in(source, "javascript")
    }

    fn page_gate_in(source: &str, language: &str) -> Option<Taint> {
        let offset = source.find("res.send(").expect("sink present in fixture");
        crate::scanners::syntax::parse(source, language)
            .gate_at(source, offset, Gate::RequestTextInPage, None)
            .expect("the page gate was asked")
    }

    #[test]
    fn a_cast_does_not_hide_a_request_value() {
        // `(req.query as any).name` is request text rendered as a page. The
        // chain stopped at the cast the classifier reads through, so it was
        // not recognised as request input and the page was not reported.
        let source = "app.get('/', (req: Request, res: Response) => { res.send((req.query as any).name); });\n";
        assert!(matches!(
            page_gate_in(source, "typescript"),
            Some(Taint::Tainted {
                origin: dataflow::Origin::External
            })
        ));

        // The whole object under a cast is still the whole object.
        let source =
            "app.get('/', (req: Request, res: Response) => { res.send(req.body as any); });\n";
        assert_eq!(page_gate_in(source, "typescript"), None);
    }

    #[test]
    fn a_whole_request_object_is_not_a_page_however_it_is_written() {
        // Express serializes an object as JSON. Only the dotted, unbracketed
        // spelling of `req.body` was recognised as one, so the same access in
        // brackets or parentheses was reported as reflected request text.
        for value in [
            "req.body",
            "req[\"body\"]",
            "req['body']",
            "(req.body)",
            "await req.body",
            "req?.body",
            "req.query",
            "req['params']",
            "ctx.request.body",
            "ctx['request']['query']",
        ] {
            let source = format!("app.get('/', async (req, res) => {{ res.send({value}); }});\n");
            assert_eq!(page_gate(&source), None, "{value}");
        }
    }

    #[test]
    fn a_request_value_is_a_page_however_it_is_written() {
        // A member named like a request's own object is still one value of
        // it: `req.query.body` is whatever the query holds under `body`.
        for value in [
            "req.query.name",
            "req['query']['name']",
            "(req.query.name)",
            "req.query.body",
            "req['query']['body']",
            "req.body[key]",
        ] {
            let source = format!("app.get('/', (req, res) => {{ res.send({value}); }});\n");
            assert!(
                matches!(
                    page_gate(&source),
                    Some(Taint::Tainted {
                        origin: dataflow::Origin::External
                    })
                ),
                "{value}"
            );
        }
    }
}
