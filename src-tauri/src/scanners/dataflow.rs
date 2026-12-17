//! Where the value reaching a dangerous call came from.
//!
//! A pattern rule can say "this is `eval(`". It cannot say whether the argument
//! is a string literal or something a request body controls, and that is the
//! entire difference between a finding and a nuisance. On the committed corpus,
//! adding the constant-argument cases dropped precision from 100% to 71.4%
//! without changing a single rule.
//!
//! This answers the narrower question the rules cannot: **for the value that
//! reaches this sink, can an attacker choose it?**
//!
//! Three deliberate limits, because the alternative is a research project:
//!
//! * **Intraprocedural.** Analysis stops at the enclosing function. Following a
//!   value across call boundaries needs a call graph, and a wrong one produces
//!   confident nonsense.
//! * **Unknown keeps the finding.** Only a value positively shown to be
//!   constant is suppressed. A false negative in a security scanner is worse
//!   than a false positive, so every case this cannot decide stays reported.
//! * **Definitions are not flow-sensitive.** A variable reassigned in a branch
//!   is treated as tainted if *any* reaching definition is tainted. That
//!   over-approximates toward reporting, which is the safe direction.

use tree_sitter::Node;

/// What is known about the value reaching a sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taint {
    /// A literal, or a name that resolves to one. An attacker cannot choose it.
    Constant,
    /// Passed through a transform that neutralizes *this sink's* weakness.
    Sanitized {
        /// The call responsible, so a reviewer can check the claim.
        by: &'static str,
    },
    /// Sanitized, but for a different weakness than this sink's.
    ///
    /// The most useful thing the analysis can tell a reviewer: there *is*
    /// sanitization on this path, and it does not cover this sink. Someone
    /// wrote that call believing it made the line safe. Reported, never
    /// suppressed, and carried into the review as evidence.
    SanitizedElsewhere {
        by: &'static str,
        /// What that call does cover.
        covers: &'static str,
    },
    /// Traces to a value an attacker can choose.
    Tainted {
        /// Where it entered. The distinction decides whether some weakness
        /// classes are worth reporting at all — see [`Origin`].
        origin: Origin,
    },
    /// Undetermined. The finding stands.
    Unknown,
}

/// How an attacker-chosen value entered the function.
///
/// The difference is not cosmetic. `eval(x)` is dangerous whatever `x` is,
/// because evaluating anything dynamic is the defect. `fetch(url)` is a
/// library's entire purpose, and only becomes a vulnerability when the URL
/// comes from an inbound request rather than from whoever called the function.
///
/// Intraprocedural analysis cannot tell whether a parameter is reachable from
/// a request handler — that needs a call graph. So for weakness classes where
/// a caller-supplied value is the ordinary case, only `External` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A parameter of the enclosing function. Attacker-controlled only if some
    /// caller passes attacker data, which is not visible from here.
    Parameter,
    /// A request, argv, an environment read, or another inbound source.
    /// Attacker-controlled by construction.
    External,
}
/// Weakness classes where the *call* is the defect rather than the value
/// reaching it.
///
/// `Math.random()` is not made unpredictable by `.toString(36).slice(2)`, and
/// an XML parser left at its defaults is not hardened by the filename it is
/// handed. For these, argument taint answers a question nobody asked, and
/// letting it clear the finding is how `Math.random()` came to be suppressed
/// by the constant `2` in a downstream `.slice(2)`.
///
/// The list is keyed on the *rule's* CWE, so a new rule reporting the same
/// weakness under a sibling number does not inherit the exemption. That cost
/// 19 findings once already: `new java.util.Random().nextInt(99)` was cleared
/// by the constant 99 because the rule said CWE-330 and only CWE-338 was
/// listed. Sibling numbers for one weakness belong here together.
const CALL_IS_THE_DEFECT: &[&str] = &[
    "CWE-330", "CWE-338", "CWE-611", "CWE-327", "CWE-328", "CWE-295",
    // `cookie.setSecure(false)` is the defect *because* its argument is the
    // constant false. Reading that as "nobody can choose this value" would
    // suppress every instance of it.
    "CWE-614", // `debug=True` and `verify_signature: False` likewise.
    "CWE-489", "CWE-347",
];

/// Is this weakness about the call itself rather than its input?
pub fn call_is_the_defect(sink_cwe: Option<&str>) -> bool {
    sink_cwe.is_some_and(|cwe| CALL_IS_THE_DEFECT.contains(&cwe))
}

/// Weakness classes where a caller-supplied value is the ordinary case.
///
/// Reporting these on any parameter made `js-ssrf` fire 148 times across a
/// dependency tree — half of every finding — because taking a URL is what an
/// HTTP wrapper does. Requiring an inbound source trades recall for a rule
/// somebody will actually leave switched on.
const REQUIRES_EXTERNAL_ORIGIN: &[&str] = &["CWE-918", "CWE-22"];

/// Does this weakness class need the value to come from outside the program?
pub fn requires_external_origin(sink_cwe: Option<&str>) -> bool {
    sink_cwe.is_some_and(|cwe| REQUIRES_EXTERNAL_ORIGIN.contains(&cwe))
}

/// A transform that neutralizes specific weakness classes.
///
/// The CWE list is the entire point. Sanitizers are sink-specific:
/// `escapeHtml` neutralizes markup and does nothing whatsoever about code
/// execution, so treating sanitizers generically would silently drop live RCE.
/// A recognised call only excuses a sink whose CWE it actually covers.
struct Sanitizer {
    /// Matched against the called name, or the final member of a call chain.
    name: &'static str,
    /// Optional receiver allowlist when the bare method name is ambiguous.
    /// `None` accepts any receiver (or bare call); `Some(list)` accepts a bare
    /// call or a receiver whose root/final name appears in `list`.
    receivers: Option<&'static [&'static str]>,
    /// Weakness classes this genuinely neutralizes.
    neutralizes: &'static [&'static str],
}

/// Deliberately short, and every entry is defensible on its own.
///
/// The bar for adding one: the transform must make the value incapable of
/// carrying the named weakness, not merely less likely to. A guess here is a
/// false negative, which is the expensive direction.
const SANITIZERS: &[Sanitizer] = &[
    // Numeric coercion cannot return anything that carries code or a command.
    Sanitizer {
        name: "parseInt",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    Sanitizer {
        name: "parseFloat",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    Sanitizer {
        name: "Number",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    // Python's int()/float() raise rather than returning a hostile value.
    Sanitizer {
        name: "int",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    Sanitizer {
        name: "float",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    // A count is a number whatever was counted: `"?, " * len(ids)`.
    Sanitizer {
        name: "len",
        receivers: None,
        neutralizes: &["CWE-95", "CWE-94", "CWE-78", "CWE-89"],
    },
    // Accepts literals only; cannot evaluate code.
    Sanitizer {
        name: "literal_eval",
        receivers: Some(&["ast"]),
        neutralizes: &["CWE-95", "CWE-94"],
    },
    // Shell quoting: neutralizes metacharacters, nothing else.
    Sanitizer {
        name: "quote",
        receivers: Some(&["shlex", "pipes", "shellescape"]),
        neutralizes: &["CWE-78"],
    },
    // Percent-encoding leaves no separator, quote or angle bracket behind.
    Sanitizer {
        name: "quote",
        receivers: Some(&["parse", "urllib"]),
        neutralizes: &["CWE-79", "CWE-22", "CWE-601"],
    },
    Sanitizer {
        name: "quote_plus",
        receivers: Some(&["parse", "urllib"]),
        neutralizes: &["CWE-79", "CWE-22", "CWE-601"],
    },
    Sanitizer {
        name: "encodeURIComponent",
        receivers: None,
        neutralizes: &["CWE-79", "CWE-22", "CWE-601"],
    },
    Sanitizer {
        name: "escapeshellarg",
        receivers: None,
        neutralizes: &["CWE-78"],
    },
    // Markup escaping: neutralizes XSS, and explicitly not code or commands.
    Sanitizer {
        name: "escapeHtml",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "escape",
        receivers: Some(&[
            "html",
            "markupsafe",
            "flask",
            "cgi",
            "validator",
            "_",
            "he",
            "Markup",
        ]),
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "conditional_escape",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "escapeHTML",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "sanitizeHtml",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "clean",
        receivers: Some(&["bleach", "nh3"]),
        neutralizes: &["CWE-79"],
    },
    // Driver escaping for a value inside quotes, which is how these are used.
    Sanitizer {
        name: "escape",
        receivers: Some(&["mysql", "connection", "pool", "SqlString", "sqlstring"]),
        neutralizes: &["CWE-89"],
    },
    Sanitizer {
        name: "escape_filter_chars",
        receivers: None,
        neutralizes: &["CWE-90"],
    },
    Sanitizer {
        name: "escape_dn_chars",
        receivers: None,
        neutralizes: &["CWE-90"],
    },
    // Both return one path component with every directory removed.
    Sanitizer {
        name: "secure_filename",
        receivers: None,
        neutralizes: &["CWE-22"],
    },
    Sanitizer {
        name: "sanitize",
        receivers: Some(&[
            "DOMPurify",
            "dompurify",
            "bleach",
            "Sanitizer",
            "HtmlSanitizer",
            "PolicyFactory",
            "nh3",
        ]),
        neutralizes: &["CWE-79"],
    },
    // The encoders a Java web application actually reaches for. Each escapes
    // markup and nothing else, so none of them excuses a command or a query.
    Sanitizer {
        name: "encodeForHTML",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "encodeForHTMLAttribute",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "escapeHtml4",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    Sanitizer {
        name: "htmlEscape",
        receivers: None,
        neutralizes: &["CWE-79"],
    },
    // LDAP and XPath each have one encoder that covers their own syntax.
    Sanitizer {
        name: "encodeForLDAP",
        receivers: None,
        neutralizes: &["CWE-90"],
    },
    Sanitizer {
        name: "encodeForDN",
        receivers: None,
        neutralizes: &["CWE-90"],
    },
    Sanitizer {
        name: "encodeForXPath",
        receivers: None,
        neutralizes: &["CWE-643"],
    },
];

/// Does this call neutralize `sink_cwe`, or something else?
fn sanitizes(name: &str, receiver: Option<&str>, sink_cwe: Option<&str>) -> Taint {
    // One name can belong to several libraries: `shlex.quote` and
    // `urllib.parse.quote` protect different sinks, so the receiver decides.
    // A bare call could be any of them and takes the first that covers the sink.
    let mut entries = SANITIZERS.iter().filter(|entry| {
        entry.name == name
            && match (entry.receivers, receiver) {
                (Some(allowed), Some(recv)) => {
                    let leaf = recv.rsplit('.').next().unwrap_or(recv);
                    allowed.iter().any(|ok| ok.eq_ignore_ascii_case(leaf))
                }
                _ => true,
            }
    });
    let Some(first) = entries.next() else {
        return Taint::Unknown;
    };
    let entry = std::iter::once(first)
        .chain(entries)
        .find(|entry| sink_cwe.is_some_and(|cwe| entry.neutralizes.contains(&cwe)))
        .unwrap_or(first);
    match sink_cwe {
        Some(cwe) if entry.neutralizes.contains(&cwe) => Taint::Sanitized { by: entry.name },
        // A recognised transform that does not cover this weakness. Worth
        // saying out loud rather than treating as if nothing were there.
        _ => Taint::SanitizedElsewhere {
            by: entry.name,
            covers: entry.neutralizes.first().copied().unwrap_or(""),
        },
    }
}

/// How far a name is followed before giving up.
///
/// A bound rather than a preference: a scan target can define a chain of
/// assignments as long as it likes, and the walk must terminate on hostile
/// input the same way the parsers do.
const MAX_RESOLUTION_DEPTH: usize = 16;

/// Identifiers whose members are attacker-controlled by construction.
///
/// Deliberately short. A long list of framework globals would be guesswork
/// about someone else's code; these are the ones that mean the same thing
/// across essentially every codebase in their language.
const TAINTED_ROOTS: &[&str] = &[
    // JavaScript / TypeScript
    "req",
    "request",
    "ctx",
    "context",
    "event",
    "params",
    "query",
    "body",
    // Python
    "flask_request",
    "argv",
    "environ",
    // PHP superglobals. The grammar names these without the leading `$`,
    // which is what a variable's root resolves to.
    "_GET",
    "_POST",
    "_REQUEST",
    "_COOKIE",
    "_FILES",
    "_SERVER",
];

/// Roots that are also everyday variable names.
///
/// `query = "SELECT 1"` is a constant whatever it is called. These count as
/// input only when the function does not say what they hold.
const AMBIGUOUS_ROOTS: &[&str] = &["ctx", "context", "event", "params", "query", "body"];

/// Is `name` input by convention, with nothing in this function to contradict
/// the convention?
fn is_tainted_root(name: &str, function: Option<Node<'_>>, source: &str, before: usize) -> bool {
    TAINTED_ROOTS.contains(&name)
        && !(AMBIGUOUS_ROOTS.contains(&name)
            && function.is_some_and(|function| {
                !is_parameter(function, source, name)
                    && !bindings_of(function, source, name, None, before).is_empty()
            }))
}

/// Calls that return attacker-controlled data.
const TAINTED_CALLS: &[&str] = &[
    "input",
    "getenv",
    "get_json",
    "read",
    "readline",
    "recv",
    "prompt",
    // Framework reads of inbound request data, named rather than inferred from
    // a receiver: the conventional receiver names — `r` in Go, `ctx` in several
    // frameworks — are far too common to treat as request objects on sight.
    // Go net/http
    "FormValue",
    "PostFormValue",
    // Java servlets and Spring
    "getParameter",
    "getParameterValues",
    "getHeader",
    "getQueryString",
];

/// Node kinds that are literal values in the supported grammars.
fn is_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "number"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "null"
            | "concatenated_string"
            | "char_literal"
            | "character_literal"
            // Java
            | "decimal_integer_literal"
            | "decimal_floating_point_literal"
            | "true_literal"
            | "false_literal"
            | "null_literal"
            // Go
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            // Rust
            | "integer_literal"
            | "float_literal_rs"
            | "boolean_literal"
            // PHP: the double-quoted form, which may interpolate — that is
            // decided separately by is_interpolated.
            | "encapsed_string"
    )
}

/// Node kinds that name a value rather than being one.
/// The part of a dotted path after the last separator.
fn final_segment(path: &str) -> &str {
    path.rsplit(['.', ':']).next().unwrap_or(path).trim()
}

/// Whether a member access reads the process environment: `process.env.X`,
/// `os.environ.X`, or the environment map itself (`os.environ` as a
/// receiver).
fn is_environment_read(node: Node<'_>, source: &str) -> bool {
    matches!(final_segment(text(node, source)), "env" | "environ")
        || member_object(node)
            .is_some_and(|object| matches!(final_segment(text(object, source)), "env" | "environ"))
}

/// Does this name follow the universal convention for a compile-time constant?
///
/// Deliberately strict: at least two characters, and nothing but uppercase,
/// digits, and underscores. `userInput`, `body`, and `data` cannot match, so a
/// member access that might hold attacker data keeps its Unknown.
fn is_screaming_case(name: &str) -> bool {
    name.len() >= 2
        && name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_identifier_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "shorthand_property_identifier"
            // PHP calls a bare identifier a `name` and variables `variable_name`;
            // Swift calls an identifier `simple_identifier`.
            | "name"
            | "variable_name"
            | "simple_identifier"
    )
}

/// The text of a node.
fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

/// Does this string have anything substituted into it?
///
/// A JavaScript template literal and a Python f-string both parse as string
/// nodes, and both are constant only when nothing is interpolated. Missing this
/// treated `execute(f"SELECT ... {user_id}")` as a constant and dropped the
/// SQL-injection finding entirely — the exact case the rule exists for.
fn is_interpolated(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let interpolated = node.children(&mut cursor).any(|child| {
        matches!(
            child.kind(),
            "template_substitution"
                | "interpolation"
                | "string_interpolation"
                // PHP embeds the variable straight into the string, and Swift
                // names its interpolation differently again.
                | "variable_name"
                | "interpolated_expression"
        )
    });
    interpolated
}

/// The receiver of a member access, whatever the grammar calls that field.
///
/// JavaScript and Java say `object`, Go says `operand`, Rust says `value`.
/// Looking for only one of them silently truncated the chain walk.
fn member_object<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    node.child_by_field_name("object")
        .or_else(|| node.child_by_field_name("operand"))
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| {
            // PHP labels neither side of `$_GET['x']`, so the thing being
            // indexed is simply the first child.
            (node.kind() == "subscript_expression").then(|| node.named_child(0))?
        })
}

/// What a method was called *on*, when it was called on something.
///
/// `cookie.getValue()` -> `cookie`. `URLDecoder.decode(..)` -> the type name,
/// which resolves to nothing and is harmless to ask about.
fn call_receiver<'tree>(call: Node<'tree>) -> Option<Node<'tree>> {
    // Java names the receiver directly on the invocation.
    if let Some(object) = call.child_by_field_name("object") {
        return Some(object);
    }
    let function = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))?;
    is_member_kind(function.kind())
        .then(|| member_object(function))
        .flatten()
}

fn is_member_kind(kind: &str) -> bool {
    matches!(
        kind,
        "member_expression"
            | "selector_expression"
            | "field_access"
            | "attribute"
            // Rust
            | "field_expression"
            | "scoped_identifier"
            // C#
            | "member_access_expression"
            // Kotlin and Swift
            | "navigation_expression"
    )
}

/// One link of a member chain: `a.b`, `a["b"]`, C#'s `array_access`.
fn is_member_access(kind: &str) -> bool {
    is_member_kind(kind) || matches!(kind, "subscript" | "subscript_expression" | "array_access")
}

fn is_call_kind(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "call"
            | "new_expression"
            | "method_invocation"
            // Java
            | "object_creation_expression"
            // C#
            | "invocation_expression"
            // PHP
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
    )
}

/// The outermost call of the chain the sink belongs to.
///
/// `Command::new("sh")` is flagged because it spawns a shell, but the value an
/// attacker chooses arrives later, in `.arg(user)`. Stopping at the innermost
/// call would read only `"sh"`, call it constant, and drop the finding — which
/// is what happened before this walked the chain.
///
/// Climbing continues only while the sink sits in the *callee* of the parent
/// call, which is exactly what a fluent chain looks like. A call in argument
/// position is a different expression and is classified on its own.
/// The call whose own syntax the offset sits in, without following a chain.
///
/// `enclosing_call` deliberately climbs to the outermost call of a fluent
/// chain, which is what taint wants: every argument in the chain reaches the
/// same expression. A rule asking about *one* call's own argument needs the
/// opposite — `MessageDigest.getInstance(alg).digest(data)` has `alg` as
/// argument 0 of `getInstance` and `data` as argument 0 of the chain.
pub fn innermost_call<'tree>(root: Node<'tree>, offset: usize) -> Option<Node<'tree>> {
    let mut node = root.descendant_for_byte_range(offset, offset)?;
    while !is_call_kind(node.kind()) {
        node = node.parent()?;
    }
    Some(node)
}

pub fn enclosing_call<'tree>(root: Node<'tree>, offset: usize) -> Option<Node<'tree>> {
    let mut node = root.descendant_for_byte_range(offset, offset)?;
    while !is_call_kind(node.kind()) {
        node = node.parent()?;
    }
    loop {
        let Some(parent) = node.parent() else {
            return Some(node);
        };
        let ascend = if is_member_kind(parent.kind()) {
            // Chained through a member access: `.arg(...)` on the result.
            true
        } else if is_call_kind(parent.kind()) {
            // Part of the parent call's callee rather than its arguments. A
            // call in argument position is a separate expression, classified
            // on its own.
            !parent
                .child_by_field_name("arguments")
                .or_else(|| parent.child_by_field_name("argument"))
                .is_some_and(|args| args.byte_range().contains(&node.start_byte()))
        } else {
            false
        };
        if !ascend {
            return Some(node);
        }
        node = parent;
    }
}

/// Does the finding *name* this call, rather than merely sit inside it?
///
/// Argument taint only says something about a finding that is the call:
/// `exec(cmd)` is judged by `cmd`. A finding nested inside an argument —
/// `element.innerHTML = value` within a callback passed to `useEffect` — has
/// no relationship to that call's arguments, and judging it by them was
/// silently suppressing XSS findings for reasons that had nothing to do with
/// them.
///
/// Stated by exclusion rather than by enumerating callee shapes: Java's `new
/// File(..)`, Go's method values, and Rust's turbofish all spell a callee
/// differently, but every language agrees on where the arguments are.
pub fn names_the_call(call: Node<'_>, offset: usize) -> bool {
    !chain_arguments(call)
        .iter()
        .any(|argument| argument.byte_range().contains(&offset))
}

/// The node holding a call's arguments.
///
/// Most grammars label it as a field. Kotlin and Swift do not: both spell it
/// `value_arguments` as an ordinary child, and Swift puts that inside a
/// `call_suffix`. Missing this made every Kotlin call look like it took no
/// arguments, so `exec("ls -la")` came back Unknown instead of Constant.
fn argument_list<'tree>(call: Node<'tree>) -> Option<Node<'tree>> {
    if let Some(list) = call
        .child_by_field_name("arguments")
        .or_else(|| call.child_by_field_name("argument"))
    {
        return Some(list);
    }
    let mut cursor = call.walk();
    for child in call.children(&mut cursor) {
        match child.kind() {
            "value_arguments" => return Some(child),
            "call_suffix" => {
                let mut inner = child.walk();
                let list = child
                    .children(&mut inner)
                    .find(|node| node.kind() == "value_arguments");
                if let Some(list) = list {
                    return Some(list);
                }
            }
            _ => {}
        }
    }
    None
}

/// The arguments of one call, not of the chain it belongs to.
pub fn own_arguments<'tree>(call: Node<'tree>) -> Vec<Node<'tree>> {
    let Some(list) = argument_list(call) else {
        return Vec::new();
    };
    let mut arguments = Vec::new();
    let mut cursor = list.walk();
    for child in list.children(&mut cursor) {
        if !child.is_named() || child.kind() == "comment" {
            continue;
        }
        // Kotlin, Swift, and PHP wrap each argument in a node of its own; the
        // expression is inside it.
        if matches!(child.kind(), "value_argument" | "argument") {
            let mut inner = child.walk();
            arguments.extend(
                child
                    .children(&mut inner)
                    .filter(|node| node.is_named() && node.kind() != "comment"),
            );
        } else {
            arguments.push(child);
        }
    }
    arguments
}

/// Every argument passed anywhere in a call chain.
///
/// A fluent chain is one expression as far as an attacker is concerned: if any
/// link takes a value they control, the whole thing does.
pub fn chain_arguments<'tree>(call: Node<'tree>) -> Vec<Node<'tree>> {
    let mut arguments = Vec::new();
    let mut stack = vec![call];
    while let Some(node) = stack.pop() {
        if is_call_kind(node.kind()) {
            arguments.extend(own_arguments(node));
        }
        // Descend the callee only: arguments are collected, not walked into,
        // so a nested call stays one argument rather than contributing its own.
        if let Some(callee) = node.child_by_field_name("function") {
            stack.push(callee);
        }
        // Java embeds the receiver in the invocation itself rather than in a
        // member node, so a chain like `new FileInputStream(path).close()`
        // left nothing behind to descend into and the whole chain read as
        // having no arguments at all.
        if is_call_kind(node.kind()) {
            if let Some(object) = node.child_by_field_name("object") {
                stack.push(object);
            }
        }
        if is_member_kind(node.kind()) {
            if let Some(object) = member_object(node) {
                stack.push(object);
            }
        }
    }
    arguments
}

/// Look through nodes that only wrap a single expression.
///
/// Go puts both sides of `a := b` inside an `expression_list`, so the value
/// being classified was the wrapper rather than the call, and every Go binding
/// resolved to Unknown.
fn unwrap_expression<'tree>(node: Node<'tree>) -> Node<'tree> {
    let mut current = node;
    loop {
        if !matches!(
            current.kind(),
            "expression_list" | "parenthesized_expression" | "expression_statement" | "group"
        ) {
            return current;
        }
        let mut cursor = current.walk();
        let named: Vec<_> = current
            .children(&mut cursor)
            .filter(Node::is_named)
            .collect();
        match named.as_slice() {
            [only] => current = *only,
            _ => return current,
        }
    }
}

/// Classify the value an expression evaluates to.
pub fn classify_expression(
    node: Node<'_>,
    source: &str,
    function: Option<Node<'_>>,
    sink_cwe: Option<&str>,
    scope: Scope<'_>,
) -> Taint {
    classify_with_depth(node, source, function, sink_cwe, 0, scope)
}

/// What the classifier knows beyond the file in front of it.
///
/// Only Java calls are followed, so a build without the Java grammar carries
/// this without reading it.
#[derive(Clone, Copy, Default)]
#[cfg_attr(not(feature = "grammar-java"), allow(dead_code))]
pub struct Scope<'a> {
    /// The target's Java declarations, for following a call into another file.
    project: Option<&'a super::java_project::JavaProject>,
    /// One function's parameters, bound to what its caller passed.
    bound: Option<Bound<'a>>,
    /// Calls already being followed on this path.
    calls: usize,
    /// Follow only the attacker's own text.
    ///
    /// Most rules ask "could this be dangerous?" and keep what they cannot
    /// decide. A rule about a call every application makes, such as
    /// `res.send(page)`, has to ask the opposite: is this provably the text a
    /// request carried? `render(template, name)` contains the request's value
    /// and is not the request's value, so a call only passes its input on
    /// when it is known to keep the text.
    strict: bool,
}

#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "grammar-java"), allow(dead_code))]
struct Bound<'a> {
    /// `Node::id` of the function whose parameters these are.
    function: usize,
    /// The caller's assessment of each argument, by position.
    arguments: &'a [Taint],
}

impl<'a> Scope<'a> {
    /// Classify with the target's declarations available.
    pub fn in_project(project: &'a super::java_project::JavaProject) -> Self {
        Self {
            project: Some(project),
            ..Self::default()
        }
    }

    /// Classify for a rule that reports proven request text only.
    pub fn strict() -> Self {
        Self {
            strict: true,
            ..Self::default()
        }
    }
}

/// What a request object holds that its sender wrote.
///
/// `req.user`, `request.session` and `req.method` are on the same object and
/// are the server's, so a strict reading needs the member, not just the root.
const REQUEST_INPUT_MEMBERS: &[&str] = &[
    "query",
    "body",
    "params",
    "param",
    "cookies",
    "signedCookies",
    "headers",
    "header",
    "args",
    "form",
    "values",
    "json",
    "get_json",
    "data",
    "get_data",
    "files",
    "GET",
    "POST",
    "COOKIES",
    "query_params",
    "query_string",
    "path_params",
    "view_args",
    "rawBody",
    "get",
];

/// Roots a strict reading accepts. `query` or `body` alone could be anything.
const REQUEST_ROOTS: &[&str] = &["req", "request", "flask_request", "ctx"];

/// Members of a request that hold a whole parsed object. A response sends
/// those as JSON, not as a page.
const WHOLE_REQUEST_OBJECTS: &[&str] = &[
    "body", "query", "params", "headers", "cookies", "json", "args", "form",
];

/// One link of a member chain: a name or a literal key, or an index whose
/// value the source does not name.
pub(super) enum Link<'a> {
    Named(&'a str),
    /// `req.query[key]`: some member of the request's query. The chain is
    /// still the request's; only the member's name is unknown.
    Dynamic,
}

/// The links of a member chain, outermost last: `req['query'].name` ->
/// `[Named("req"), Named("query"), Named("name")]`.
///
/// Read from the tree rather than the text, so a dotted and a bracket access,
/// optional chaining and a parenthesised link are one chain. `None` where the
/// chain is not rooted at a name: a call's result, a literal, an expression.
pub(super) fn chain_segments<'a>(node: Node<'_>, source: &'a str) -> Option<Vec<Link<'a>>> {
    let mut segments = Vec::new();
    let mut current = unwrap_expression(node);
    loop {
        if is_member_access(current.kind()) {
            segments.push(literal_key(current, source).map_or(Link::Dynamic, Link::Named));
            current = unwrap_expression(member_object(current)?);
        } else if matches!(
            current.kind(),
            "non_null_expression" | "await" | "await_expression"
        ) {
            // `req!.body`, `await req.body`: the chain continues underneath.
            current = unwrap_expression(current.named_child(0)?);
        } else if is_cast(current.kind()) {
            // `req.body as any`: a cast restates the type, not the chain, and
            // the classifier reads through it the same way.
            current = unwrap_expression(cast_value(current)?);
        } else if is_identifier_kind(current.kind()) {
            segments.push(Link::Named(text(current, source)));
            segments.reverse();
            return Some(segments);
        } else {
            return None;
        }
    }
}

fn is_cast(kind: &str) -> bool {
    matches!(
        kind,
        "cast_expression" | "type_conversion_expression" | "as_expression"
    )
}

/// The value a cast restates the type of. TypeScript's `x as T` names no
/// field: its value is the first child, ahead of the keyword and the type.
fn cast_value(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("value").or_else(|| {
        (node.kind() == "as_expression")
            .then(|| node.named_child(0))
            .flatten()
    })
}

/// The chain's root and the request member it reaches: `req` and `query`
/// for `req.query.name`, `req['query'][key]` and Koa's `ctx.request.query`.
/// `req[key]` reaches no named member, so nothing may be guessed about it.
fn request_member<'a, 'b>(segments: &'a [Link<'b>]) -> Option<(&'b str, &'b str, &'a [Link<'b>])> {
    let [Link::Named(root), Link::Named(member), rest @ ..] = segments else {
        return None;
    };
    if !REQUEST_ROOTS.contains(root) {
        return None;
    }
    // Koa and Express both nest the raw request once more.
    match (*member == "request", rest) {
        (true, [Link::Named(nested), rest @ ..]) => REQUEST_INPUT_MEMBERS
            .contains(nested)
            .then_some((*root, *nested, rest)),
        (true, _) => None,
        (false, _) => REQUEST_INPUT_MEMBERS
            .contains(member)
            .then_some((*root, *member, rest)),
    }
}

/// Is this member chain request text: `req.query.name`, `request.args`?
fn is_request_input(chain: Node<'_>, source: &str) -> bool {
    chain_segments(chain, source).is_some_and(|segments| request_member(&segments).is_some())
}

/// Is this chain the request's own parsed object, as Express and Flask hand
/// it to a handler: `req.body`, `ctx.request.query`, `request.form`, however
/// the access is written? Not `req.query.body`, which is one value of the
/// query, nor `req.body[key]`: a response sends the object as JSON and those
/// as text.
pub(super) fn is_whole_request_object(chain: Node<'_>, source: &str) -> bool {
    let Some(segments) = chain_segments(chain, source) else {
        return false;
    };
    request_member(&segments)
        .is_some_and(|(_, member, rest)| rest.is_empty() && WHOLE_REQUEST_OBJECTS.contains(&member))
}

/// Methods whose result is text taken from the receiver.
const TEXT_METHODS: &[&str] = &[
    "strip",
    "lstrip",
    "rstrip",
    "split",
    "splitlines",
    "lower",
    "upper",
    "title",
    "capitalize",
    "replace",
    "format",
    "join",
    "decode",
    "encode",
    "get",
    "pop",
    "concat",
    "trim",
    "trimStart",
    "trimEnd",
    "slice",
    "substring",
    "substr",
    "toString",
    "toLowerCase",
    "toUpperCase",
    "repeat",
    "padStart",
    "padEnd",
    "at",
    "charAt",
    "removeprefix",
    "removesuffix",
];

/// Calls whose result is text taken from an argument.
const TEXT_FROM_ARGUMENTS: &[&str] = &[
    "format",
    "join",
    "replace",
    "concat",
    "str",
    "String",
    "unquote",
    "unquote_plus",
    "b64decode",
    "urlsafe_b64decode",
    "decodeURIComponent",
    "decodeURI",
    "unescape",
    "Markup",
    "mark_safe",
    // A path made from a name still holds the name.
    "Path",
    "PurePath",
    "normpath",
    "abspath",
    "realpath",
    "expanduser",
    "normalize",
    "resolve",
];

/// Calls followed into one another before the classifier stops following.
#[cfg(feature = "grammar-java")]
const MAX_FOLLOWED_CALLS: usize = 4;

fn classify_with_depth(
    node: Node<'_>,
    source: &str,
    function: Option<Node<'_>>,
    sink_cwe: Option<&str>,
    depth: usize,
    scope: Scope<'_>,
) -> Taint {
    if depth > MAX_RESOLUTION_DEPTH {
        return Taint::Unknown;
    }

    let node = unwrap_expression(node);
    let kind = node.kind();

    // `(String) names.nextElement()`. A cast restates the type of a value
    // without changing who chose it, and `unwrap_expression` cannot fold it
    // away because the type sits beside the value as a second named child.
    if is_cast(kind) {
        if let Some(value) = cast_value(node) {
            return classify_with_depth(value, source, function, sink_cwe, depth + 1, scope);
        }
    }

    if matches!(kind, "keyword_argument" | "labeled_argument") {
        return match node.child_by_field_name("value") {
            Some(value) => classify_with_depth(value, source, function, sink_cwe, depth + 1, scope),
            None => Taint::Unknown,
        };
    }

    if is_literal_kind(kind) || kind == "template_string" {
        // An interpolated string is not a constant, whatever its node kind.
        // Whether the interpolated value is itself attacker-controlled is a
        // separate question this does not try to answer, so it stays Unknown
        // and the finding stands.
        // What is substituted into it decides, where the grammar shows that.
        return match interpolated_values(node) {
            Some(values) if values.is_empty() => Taint::Constant,
            Some(values) => combine_all(values.into_iter().map(|value| {
                classify_with_depth(value, source, function, sink_cwe, depth + 1, scope)
            })),
            None if is_interpolated(node) => Taint::Unknown,
            None => Taint::Constant,
        };
    }

    // `a if ready else b`, `ready ? a : b`: either branch may be the value.
    if matches!(kind, "conditional_expression" | "ternary_expression") && is_dynamic(node) {
        let branches = match (
            node.child_by_field_name("consequence"),
            node.child_by_field_name("alternative"),
        ) {
            (Some(yes), Some(no)) => Some((yes, no)),
            // Python labels nothing: value, condition, other value.
            _ => node.named_child(0).zip(node.named_child(2)),
        };
        return match branches {
            Some((yes, no)) => combine(
                classify_with_depth(yes, source, function, sink_cwe, depth + 1, scope),
                classify_with_depth(no, source, function, sink_cwe, depth + 1, scope),
            ),
            None => Taint::Unknown,
        };
    }

    if matches!(kind, "await" | "await_expression") {
        return match node.named_child(0) {
            Some(value) => classify_with_depth(value, source, function, sink_cwe, depth + 1, scope),
            None => Taint::Unknown,
        };
    }

    // A literal collection is as constant as the things in it.
    //
    // `new String[] {"username", "password"}` read as Unknown, and one Unknown
    // argument makes the whole call Unknown — so an unrelated constant array
    // beside the argument a rule cares about flipped the verdict, the same way
    // a static constant did. Unlike the naming convention above this needs no
    // heuristic: if every element is constant, the collection is.
    if matches!(
        kind,
        "array_creation_expression" | "array_initializer" | "array" | "list" | "tuple" | "set"
    ) {
        // For `new T[] {..}` the elements hang off a `value` child; the type
        // and dimensions are siblings that are not values at all.
        let elements = node.child_by_field_name("value").unwrap_or(node);
        let mut cursor = elements.walk();
        let items: Vec<_> = elements
            .children(&mut cursor)
            .filter(|child| child.is_named() && child.kind() != "comment")
            .collect();
        // `new String[10]` has no elements to reason about, and whatever is
        // written into it later is not visible here.
        if items.is_empty() {
            return Taint::Unknown;
        }
        return combine_all(
            items.into_iter().map(|item| {
                classify_with_depth(item, source, function, sink_cwe, depth + 1, scope)
            }),
        );
    }

    // A binary expression is constant only if both sides are.
    if matches!(
        kind,
        "binary_expression" | "binary_operator" | "boolean_operator"
    ) {
        let left = node.child_by_field_name("left");
        let right = node.child_by_field_name("right");
        return match (left, right) {
            (Some(left), Some(right)) => {
                let left = classify_with_depth(left, source, function, sink_cwe, depth + 1, scope);
                let right =
                    classify_with_depth(right, source, function, sink_cwe, depth + 1, scope);
                combine(left, right)
            }
            _ => Taint::Unknown,
        };
    }

    // `req.body.expression` — the root decides.
    if is_member_access(kind) {
        if scope.strict {
            if is_request_input(node, source) {
                return Taint::Tainted {
                    origin: Origin::External,
                };
            }
        } else if let Some(root) = leftmost_identifier(node, source) {
            if is_tainted_root(root, function, source, node.start_byte()) {
                return Taint::Tainted {
                    origin: Origin::External,
                };
            }
        }
        // Reaching into a value the attacker chose yields a value the attacker
        // chose. `map.get(k)` gets there through the receiver rule below, but
        // the subscript forms are syntax rather than calls: `param = values[0]`
        // where `values` came from `request.getParameterMap()` is how 35 of the
        // OWASP Benchmark path traversals read their input.
        //
        // Only a tainted base decides anything. A constant or unresolvable one
        // falls through to the naming convention below, so this can reveal a
        // finding but never hide one.
        let base = member_object(node).or_else(|| node.child_by_field_name("array"));
        if let Some(base) = base {
            // `m["a"]` is what was stored under `"a"`, not under `"b"`.
            let key = is_dynamic(node)
                .then(|| literal_key(node, source))
                .flatten();
            let local = function.filter(|function| {
                key.is_some()
                    && is_identifier_kind(base.kind())
                    && !is_parameter(*function, source, text(base, source))
            });
            let assessed = match local {
                Some(function) => resolve_binding(
                    function,
                    source,
                    text(base, source),
                    key,
                    node.start_byte(),
                    sink_cwe,
                    depth,
                    scope,
                ),
                None => classify_with_depth(base, source, function, sink_cwe, depth + 1, scope),
            };
            if let tainted @ Taint::Tainted { .. } = assessed {
                return tainted;
            }
        }
        // `process.env.TARGET`, `os.environ.TARGET`. An environment read is an
        // inbound source whatever it is called, and its name usually follows
        // the SCREAMING_SNAKE_CASE convention below — which read a value set
        // by whoever launched the program as a compile-time constant, and
        // cleared `fetch(process.env.TARGET_URL)` and
        // `child_process.exec(process.env.CMD)`.
        if !scope.strict && is_environment_read(node, source) {
            return Taint::Tainted {
                origin: Origin::External,
            };
        }
        // `java.sql.Statement.RETURN_GENERATED_KEYS`, `StandardCharsets.UTF_8`.
        //
        // A SCREAMING_SNAKE_CASE final segment names a compile-time constant
        // by a convention every language here shares, and reading one as
        // Unknown is not merely imprecise: one Unknown argument makes the
        // whole call Unknown, so a flags constant sitting beside the argument
        // a rule actually cares about was flipping the verdict.
        // `statement.execute(sql, RETURN_GENERATED_KEYS)` reported where
        // `statement.execute(sql)` did not, for no difference in the SQL.
        //
        // Checked after the tainted roots above, so `REQUEST.BODY` — however
        // unlikely — still loses to being rooted at a request.
        if is_screaming_case(final_segment(text(node, source))) {
            return Taint::Constant;
        }
        return Taint::Unknown;
    }

    if is_call_kind(kind) && is_dynamic(node) && builds_placeholders(node, source) {
        return Taint::Constant;
    }

    if is_call_kind(kind) {
        // `request.args.get(...)` — the call is rooted at a request object, so
        // whatever it returns came from outside. Checked before the name list
        // because no list of method names covers every framework accessor.
        if let Some(callee) = node.child_by_field_name("function") {
            if scope.strict {
                if is_request_input(callee, source) {
                    return Taint::Tainted {
                        origin: Origin::External,
                    };
                }
            } else if let Some(root) = leftmost_identifier(callee, source) {
                if is_tainted_root(root, function, source, node.start_byte()) {
                    return Taint::Tainted {
                        origin: Origin::External,
                    };
                }
            }
        }
        if let Some(name) = called_name(node, source) {
            let receiver = node
                .child_by_field_name("function")
                .and_then(|callee| callee.child_by_field_name("object"))
                .or_else(|| node.child_by_field_name("object"))
                .map(|obj| text(obj, source));
            // Checked before the source list: a value read from input and then
            // coerced to a number is no longer dangerous for this sink.
            //
            // Anyone can write a function called `clean`. Bare, it is only
            // taken for the library's where importing it bare is the idiom:
            // `from markupsafe import escape`.
            let anyones = receiver.is_none()
                && match name {
                    "clean" => true,
                    "escape" => !is_dynamic(node),
                    _ => false,
                };
            match sanitizes(name, receiver, sink_cwe) {
                Taint::Unknown => {}
                _ if anyones => {}
                assessed => return assessed,
            }
            if scope.strict {
                // Only text the call is known to keep.
                let receiver = call_receiver(node).filter(|_| TEXT_METHODS.contains(&name));
                let arguments = if TEXT_FROM_ARGUMENTS.contains(&name) {
                    own_arguments(node)
                } else {
                    Vec::new()
                };
                let kept: Vec<_> = receiver.into_iter().chain(arguments).collect();
                return if kept.is_empty() {
                    Taint::Unknown
                } else {
                    combine_all(kept.into_iter().map(|value| {
                        classify_with_depth(value, source, function, sink_cwe, depth + 1, scope)
                    }))
                };
            }
            if TAINTED_CALLS.contains(&name) {
                return Taint::Tainted {
                    origin: Origin::External,
                };
            }
        }
        // A Java method this call is known to reach, in this file or another
        // one the project declares, is read: its `return`s are classified
        // with its parameters bound to what this call passes. OWASP's
        // `doSomething(request, param)` returning `htmlEscape(param)`, and
        // `scr.getTheValue("key")` returning `"bar"`. Checked before the
        // operand rule below, which would otherwise read the request argument
        // as the result. Only a constant, sanitized or externally tainted
        // outcome is taken; anything else falls through unchanged.
        #[cfg(feature = "grammar-java")]
        if let Some(assessed) = java_evaluate_call(node, source, function, sink_cwe, depth, scope) {
            return assessed;
        }

        // An unmodelled call carries whatever it was handed, but only when
        // that is taint. `cookie.getValue()`, `names.nextElement()`,
        // `URLDecoder.decode(param, "UTF-8")`, `new File(fileName)` — a
        // wrapper does not un-choose a value somebody else chose, and no list
        // of accessor names covers every container and codec.
        //
        // The direction is what makes this safe. Folding the operands and
        // returning the fold — the standard taint approximation — was tried
        // here and reverted: it removed 28 false SQL injection reports on the
        // OWASP Benchmark and introduced 11 false negatives, because
        //
        //     String param = scr.getTheParameter("BenchmarkTest00043");
        //
        // folds to Constant and hides a real injection. An accessor taking a
        // constant key and returning request data is not a corner case.
        //
        // So only a tainted operand returns anything. A constant or
        // unresolvable one falls through to Unknown below, exactly as before,
        // which makes this strictly additive: it can reveal a finding, never
        // hide one.
        if scope.strict {
            return Taint::Unknown;
        }
        let operands = call_receiver(node).into_iter().chain(own_arguments(node));
        for operand in operands {
            if let tainted @ Taint::Tainted { .. } =
                classify_with_depth(operand, source, function, sink_cwe, depth + 1, scope)
            {
                return tainted;
            }
        }

        // `new java.io.File(fileName)`, `Paths.get(root, name)`: a value built
        // from its inputs alone, which cannot read a request whatever it is
        // handed. Unlike the accessor case above, a constant input really
        // does make these constant. Conversions that keep the exact text
        // (`toCharArray`, `toString`) also keep a sanitized input sanitized.
        #[cfg(feature = "grammar-java")]
        if let Some((inputs, same_text)) = java_value_inputs(node, source) {
            if !inputs.is_empty() {
                let folded = combine_all(inputs.into_iter().map(|input| {
                    classify_with_depth(input, source, function, sink_cwe, depth + 1, scope)
                }));
                match folded {
                    Taint::Constant => return Taint::Constant,
                    Taint::Sanitized { .. } if same_text => return folded,
                    _ => {}
                }
            }
        }

        return Taint::Unknown;
    }

    if is_identifier_kind(kind) {
        let name = text(node, source);
        let formal_parameter =
            function.is_some_and(|function| is_parameter(function, source, name));
        // Inside a followed call, a parameter is what the caller passed.
        #[cfg(feature = "grammar-java")]
        if formal_parameter {
            if let (Some(bound), Some(function)) = (scope.bound, function) {
                if bound.function == function.id() {
                    if let Some(assessed) = java_parameter_position(function, source, name)
                        .and_then(|position| bound.arguments.get(position))
                    {
                        return *assessed;
                    }
                }
            }
        }
        #[cfg(feature = "grammar-java")]
        // The local proof has no parameter bindings. Java also forbids a
        // local declaration from shadowing this function's parameter, so
        // interpreting the method cannot prove a parameter constant.
        if !formal_parameter
            && function.is_some_and(|function| {
                super::java_values::constant_local(function, source, name, node.start_byte())
            })
        {
            return Taint::Constant;
        }
        // A value named `request` is a request however it arrived. The member
        // branch above already reads `request.body` as external; a servlet
        // writes `request.getCookies()` instead, where `request` reaches the
        // classifier on its own — and being a method parameter of `doPost` is
        // how a request object always arrives. Reading that as
        // `Origin::Parameter` cost every CWE-22 finding in Java, because that
        // class requires a proven external origin.
        if !scope.strict && is_tainted_root(name, function, source, node.start_byte()) {
            return Taint::Tainted {
                origin: Origin::External,
            };
        }
        let Some(function) = function else {
            return Taint::Unknown;
        };
        if formal_parameter {
            // A web framework fills a route handler's parameters from the URL.
            match route_parameter(function, source, name) {
                RouteParameter::Text => {
                    return Taint::Tainted {
                        origin: Origin::External,
                    }
                }
                RouteParameter::Number => return sanitizes("int", None, sink_cwe),
                RouteParameter::No => {}
            }
            return Taint::Tainted {
                origin: Origin::Parameter,
            };
        }
        return resolve_binding(
            function,
            source,
            name,
            None,
            node.start_byte(),
            sink_cwe,
            depth,
            scope,
        );
    }

    Taint::Unknown
}

/// Is this file JavaScript, TypeScript or Python?
///
/// The readings behind this are about those languages' own syntax and
/// containers. The Java results are measured separately and stay as they are.
pub(super) fn is_dynamic(node: Node<'_>) -> bool {
    let language = node.language();
    #[allow(unused_mut)]
    let mut dynamic = false;
    #[cfg(feature = "grammar-python")]
    {
        dynamic |= *language == tree_sitter_python::LANGUAGE.into();
    }
    #[cfg(feature = "grammar-javascript")]
    {
        dynamic |= *language == tree_sitter_javascript::LANGUAGE.into();
    }
    #[cfg(feature = "grammar-typescript")]
    {
        dynamic |= *language == tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            || *language == tree_sitter_typescript::LANGUAGE_TSX.into();
    }
    let _ = language;
    dynamic
}

/// The expressions substituted into a JavaScript template or Python f-string.
///
/// `None` for a string whose grammar this does not read. Adjacent Python
/// literals are one string, and `"SELECT " f"{name}"` hides the substitution
/// one level down.
fn interpolated_values<'tree>(node: Node<'tree>) -> Option<Vec<Node<'tree>>> {
    if !is_dynamic(node) {
        return None;
    }
    let mut values = Vec::new();
    let mut parts = vec![node];
    while let Some(part) = parts.pop() {
        let mut cursor = part.walk();
        for child in part.named_children(&mut cursor) {
            match child.kind() {
                "string" if part.kind() == "concatenated_string" => parts.push(child),
                "interpolation" | "template_substitution" => {
                    values.extend(
                        child
                            .child_by_field_name("expression")
                            .or_else(|| child.named_child(0)),
                    );
                }
                _ => {}
            }
        }
    }
    Some(values)
}

/// `ids.map(() => "?").join(", ")`: one placeholder per value, and none of the
/// values. It is how a driver wants an `IN (...)` list written.
fn builds_placeholders(call: Node<'_>, source: &str) -> bool {
    let mapped = if called_name(call, source) == Some("join") {
        match call_receiver(call) {
            Some(receiver) if is_call_kind(receiver.kind()) => receiver,
            _ => return false,
        }
    } else {
        call
    };
    called_name(mapped, source) == Some("map")
        && own_arguments(mapped).first().is_some_and(|callback| {
            callback.kind() == "arrow_function"
                && callback
                    .child_by_field_name("body")
                    .is_some_and(|body| is_literal_kind(body.kind()) && !is_interpolated(body))
        })
}

/// Is anything substituted into this JavaScript or Python string?
pub(super) fn has_substitution(node: Node<'_>) -> bool {
    interpolated_values(node).is_some_and(|values| !values.is_empty())
}

/// The expression a string starts with: `base` in `` `${base}/path` ``.
pub(super) fn leading_substitution(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let first = node
        .named_children(&mut cursor)
        .find(|child| child.kind() != "string_start")?;
    matches!(first.kind(), "interpolation" | "template_substitution")
        .then(|| {
            first
                .child_by_field_name("expression")
                .or_else(|| first.named_child(0))
        })
        .flatten()
}

/// The literal a subscript or member names: `m["a"]`, `m.a`, `items[0]`.
fn literal_key<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if let Some(member) = node
        .child_by_field_name("property")
        .or_else(|| node.child_by_field_name("attribute"))
    {
        return Some(text(member, source));
    }
    let key = node
        .child_by_field_name("index")
        .or_else(|| node.child_by_field_name("subscript"))?;
    (is_literal_kind(key.kind()) && !is_interpolated(key))
        .then(|| text(key, source).trim_matches(['"', '\'']))
}

enum RouteParameter {
    /// Filled from the URL or the request, as text.
    Text,
    /// Filled from the URL after the framework parsed a number out of it.
    Number,
    No,
}

/// Does a web framework fill this parameter from a request?
///
/// Flask and FastAPI bind a handler's parameters by a decorator on the
/// function, NestJS by a decorator on the parameter itself.
fn route_parameter(function: Node<'_>, source: &str, name: &str) -> RouteParameter {
    const ROUTES: &[&str] = &[
        ".route(",
        ".get(",
        ".post(",
        ".put(",
        ".patch(",
        ".delete(",
        ".websocket(",
    ];
    const NEST: &[&str] = &["@Param(", "@Query(", "@Body(", "@Headers("];
    if !is_dynamic(function) {
        return RouteParameter::No;
    }
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return RouteParameter::No;
    };
    let mut cursor = parameters.walk();
    let Some(declared) = parameters
        .named_children(&mut cursor)
        .find(|parameter| {
            let target = parameter
                .child_by_field_name("pattern")
                .or_else(|| parameter.child_by_field_name("name"))
                .or_else(|| is_identifier_kind(parameter.kind()).then_some(*parameter))
                .or_else(|| parameter.named_child(0));
            target.is_some_and(|target| text(target, source) == name)
        })
        .map(|parameter| text(parameter, source))
    else {
        return RouteParameter::No;
    };
    if NEST.iter().any(|decorator| declared.starts_with(decorator)) {
        return RouteParameter::Text;
    }
    let Some(decorated) = function
        .parent()
        .filter(|parent| parent.kind() == "decorated_definition")
    else {
        return RouteParameter::No;
    };
    let mut cursor = decorated.walk();
    let Some(route) = decorated
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "decorator")
        .map(|decorator| text(decorator, source))
        .find(|decorator| ROUTES.iter().any(|route| decorator.contains(route)))
    else {
        return RouteParameter::No;
    };
    // `db: Session = Depends(get_db)` is the application's, not the caller's.
    if matches!(name, "self" | "cls") || declared.contains("Depends(") {
        return RouteParameter::No;
    }
    let number = ["int", "float", "uuid"]
        .iter()
        .any(|kind| route.contains(&format!("<{kind}:{name}>")))
        || declared.split_once(':').is_some_and(|(_, annotation)| {
            let annotation = annotation.split('=').next().unwrap_or("").trim();
            matches!(annotation, "int" | "float" | "bool" | "UUID" | "uuid.UUID")
        });
    if number {
        RouteParameter::Number
    } else {
        RouteParameter::Text
    }
}

/// Java types whose constructor builds a value from its arguments alone.
#[cfg(feature = "grammar-java")]
const JAVA_VALUE_TYPES: &[&str] = &[
    "File",
    "URI",
    "String",
    "FileInputStream",
    "FileOutputStream",
];

/// Static Java calls that build a value from their arguments alone.
#[cfg(feature = "grammar-java")]
const JAVA_STATIC_VALUE_CALLS: &[(&str, &str)] =
    &[("Paths", "get"), ("Path", "of"), ("String", "valueOf")];

/// Methods that return the receiver's exact text in another form, or only
/// its length, so whatever made the receiver safe still holds.
#[cfg(feature = "grammar-java")]
const JAVA_SAME_TEXT_METHODS: &[&str] = &["toString", "toCharArray", "length"];

/// Methods whose result is fixed by receiver and arguments, but which change
/// the text: a constant stays constant, while sanitization may not survive
/// (`.replace("&lt;", "<")`). `getFD` is the descriptor of a stream opened on
/// the path its receiver was given.
#[cfg(feature = "grammar-java")]
const JAVA_STRING_METHODS: &[&str] = &[
    "getFD",
    "replace",
    "toLowerCase",
    "toUpperCase",
    "trim",
    "substring",
    "concat",
];

/// The inputs of a Java call whose result they alone determine, and whether
/// the result is their exact text, or `None` for any other call.
#[cfg(feature = "grammar-java")]
fn java_value_inputs<'tree>(call: Node<'tree>, source: &str) -> Option<(Vec<Node<'tree>>, bool)> {
    if *call.language() != tree_sitter_java::LANGUAGE.into() {
        return None;
    }
    let simple = |node: Node<'_>| {
        let text = text(node, source);
        let text = text.split('<').next().unwrap_or(text).trim();
        text.rsplit('.').next().unwrap_or(text).to_string()
    };
    match call.kind() {
        "object_creation_expression" => {
            // An anonymous subclass can do anything in its body.
            let mut cursor = call.walk();
            if call
                .children(&mut cursor)
                .any(|child| child.kind() == "class_body")
            {
                return None;
            }
            let created = simple(call.child_by_field_name("type")?);
            // `new String(chars)` is the same text; `new File(dir, name)` is
            // a path, which escaping for markup says nothing about.
            JAVA_VALUE_TYPES
                .contains(&created.as_str())
                .then(|| (own_arguments(call), created == "String"))
        }
        "method_invocation" => {
            let name = text(call.child_by_field_name("name")?, source);
            let object = call.child_by_field_name("object")?;
            // `new StringBuilder(text).toString()` is `text`. Only a builder
            // made right there: one held in a variable may have been appended
            // to, which no assignment records.
            if name == "toString" && object.kind() == "object_creation_expression" {
                let mut cursor = object.walk();
                let bodiless = !object
                    .children(&mut cursor)
                    .any(|child| child.kind() == "class_body");
                let built = simple(object.child_by_field_name("type")?);
                if bodiless && matches!(built.as_str(), "StringBuilder" | "StringBuffer") {
                    return Some((own_arguments(object), true));
                }
            }
            let receiver = simple(object);
            if JAVA_STATIC_VALUE_CALLS.contains(&(receiver.as_str(), name)) {
                return Some((own_arguments(call), name == "valueOf"));
            }
            let same_text = JAVA_SAME_TEXT_METHODS.contains(&name);
            (same_text || JAVA_STRING_METHODS.contains(&name)).then(|| {
                (
                    std::iter::once(object).chain(own_arguments(call)).collect(),
                    same_text,
                )
            })
        }
        _ => None,
    }
}

/// The result of a Java call whose targets are known: a method in this file
/// that nothing overrides, or methods in other files the project index says
/// the call reaches. Each target's `return`s are classified with its
/// parameters bound to this call's arguments, and the targets are folded
/// together. `None` unless that settles the call.
#[cfg(feature = "grammar-java")]
fn java_evaluate_call(
    call: Node<'_>,
    source: &str,
    function: Option<Node<'_>>,
    sink_cwe: Option<&str>,
    depth: usize,
    scope: Scope<'_>,
) -> Option<Taint> {
    if scope.calls >= MAX_FOLLOWED_CALLS || *call.language() != tree_sitter_java::LANGUAGE.into() {
        return None;
    }
    let arguments = own_arguments(call);
    let bind = || -> Vec<Taint> {
        arguments
            .iter()
            .map(|argument| {
                classify_with_depth(*argument, source, function, sink_cwe, depth + 1, scope)
            })
            .collect()
    };
    let folded = if let Some(target) = super::java_values::resolve_call(call, source) {
        let bound = bind();
        java_followed(target, source, &bound, sink_cwe, depth, scope)?
    } else {
        let project = scope.project?;
        let targets = project.callees(call, source)?;
        let bound = bind();
        let mut results = Vec::with_capacity(targets.len());
        for target in &targets {
            results.push(project.with_method(target, |method, callee_source| {
                java_followed(method, callee_source, &bound, sink_cwe, depth, scope)
            })??);
        }
        combine_all(results.into_iter())
    };
    matches!(
        folded,
        Taint::Constant
            | Taint::Sanitized { .. }
            | Taint::Tainted {
                origin: Origin::External
            }
    )
    .then_some(folded)
}

/// Every `return` of `method` classified with its parameters bound to
/// `bound`, folded; `None` for a `return;` or a method that never returns.
#[cfg(feature = "grammar-java")]
fn java_followed(
    method: Node<'_>,
    source: &str,
    bound: &[Taint],
    sink_cwe: Option<&str>,
    depth: usize,
    scope: Scope<'_>,
) -> Option<Taint> {
    if java_parameter_count(method)? != bound.len() {
        return None;
    }
    let scope = Scope {
        project: scope.project,
        bound: Some(Bound {
            function: method.id(),
            arguments: bound,
        }),
        calls: scope.calls + 1,
        strict: scope.strict,
    };
    let body = method.child_by_field_name("body")?;
    let mut values = Vec::new();
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        match node.kind() {
            // A nested class or lambda returns from itself.
            "class_body" | "lambda_expression" => continue,
            "return_statement" => {
                let mut cursor = node.walk();
                let value = node
                    .named_children(&mut cursor)
                    .find(|child| !child.kind().ends_with("comment"));
                // `return;`: nothing a caller could use.
                values.push(value?);
            }
            _ => {
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
        }
    }
    if values.is_empty() {
        return None;
    }
    Some(combine_all(values.into_iter().map(|value| {
        classify_with_depth(value, source, Some(method), sink_cwe, depth + 1, scope)
    })))
}

/// The number of declared parameters, or `None` for varargs.
#[cfg(feature = "grammar-java")]
fn java_parameter_count(method: Node<'_>) -> Option<usize> {
    let parameters = method.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let mut count = 0;
    for parameter in parameters.named_children(&mut cursor) {
        match parameter.kind() {
            "formal_parameter" => count += 1,
            kind if kind.ends_with("comment") => {}
            _ => return None,
        }
    }
    Some(count)
}

/// Where `name` sits among a Java method's parameters.
#[cfg(feature = "grammar-java")]
fn java_parameter_position(method: Node<'_>, source: &str, name: &str) -> Option<usize> {
    let parameters = method.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let position = parameters
        .named_children(&mut cursor)
        .filter(|parameter| parameter.kind() == "formal_parameter")
        .position(|parameter| {
            parameter
                .child_by_field_name("name")
                .is_some_and(|declared| text(declared, source) == name)
        });
    position
}

/// Fold the assessments of every argument in a call into one.
///
/// Tainted dominates: one attacker-chosen argument is enough. A call is only
/// constant when every argument is.
pub fn combine_all(assessments: impl Iterator<Item = Taint>) -> Taint {
    let mut folded: Option<Taint> = None;
    for assessment in assessments {
        folded = Some(match folded {
            None => assessment,
            Some(previous) => combine(previous, assessment),
        });
        if matches!(
            folded,
            Some(Taint::Tainted {
                origin: Origin::External
            })
        ) {
            return Taint::Tainted {
                origin: Origin::External,
            };
        }
    }
    folded.unwrap_or(Taint::Unknown)
}

/// Two operands combine to constant only when both are constant.
fn combine(left: Taint, right: Taint) -> Taint {
    match (left, right) {
        // An external source anywhere in the expression decides it.
        (
            Taint::Tainted {
                origin: Origin::External,
            },
            _,
        )
        | (
            _,
            Taint::Tainted {
                origin: Origin::External,
            },
        ) => Taint::Tainted {
            origin: Origin::External,
        },
        (tainted @ Taint::Tainted { .. }, _) | (_, tainted @ Taint::Tainted { .. }) => tainted,
        (Taint::Constant, Taint::Constant) => Taint::Constant,
        // A sanitized value concatenated with a constant is still safe for this
        // sink; anything less certain falls back to reporting.
        (Taint::Sanitized { by }, Taint::Constant) | (Taint::Constant, Taint::Sanitized { by }) => {
            Taint::Sanitized { by }
        }
        (Taint::Sanitized { by }, Taint::Sanitized { .. }) => Taint::Sanitized { by },
        (assessed @ Taint::SanitizedElsewhere { .. }, Taint::Constant)
        | (Taint::Constant, assessed @ Taint::SanitizedElsewhere { .. }) => assessed,
        _ => Taint::Unknown,
    }
}

/// The leftmost identifier of a member chain: `req.body.x` -> `req`.
fn leftmost_identifier<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut current = node;
    loop {
        match current.kind() {
            kind if is_member_kind(kind)
                || matches!(kind, "subscript" | "subscript_expression") =>
            {
                current = member_object(current)?;
            }
            // PHP wraps a variable's name: `$_GET` is variable_name(name).
            "variable_name" => {
                current = current.named_child(0)?;
            }
            kind if is_identifier_kind(kind) => return Some(text(current, source)),
            _ => return None,
        }
    }
}

/// The name being called, for `input()` or `os.getenv(...)`.
fn called_name<'a>(call: Node<'_>, source: &'a str) -> Option<&'a str> {
    // Java names the method directly on the invocation; there is no callee
    // node to walk into.
    if let Some(name) = call.child_by_field_name("name") {
        return Some(text(name, source));
    }
    let function = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("constructor"))?;
    if is_identifier_kind(function.kind()) {
        return Some(text(function, source));
    }
    if is_member_kind(function.kind()) {
        // `property` in JavaScript, `attribute` in Python, `field` in Go,
        // `name` in Rust's field expressions. Looking for only one of them
        // meant Go and Java method names never resolved at all.
        let member = function
            .child_by_field_name("property")
            .or_else(|| function.child_by_field_name("attribute"))
            .or_else(|| function.child_by_field_name("field"))
            .or_else(|| function.child_by_field_name("name"))?;
        return Some(text(member, source));
    }
    None
}

/// The function enclosing an offset, which bounds the analysis.
pub fn enclosing_function<'tree>(root: Node<'tree>, offset: usize) -> Option<Node<'tree>> {
    let mut node = root.descendant_for_byte_range(offset, offset)?;
    loop {
        if matches!(
            node.kind(),
            "function_declaration"
                | "function_definition"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "function"
                // PHP `function ($x) { ... }`; its `fn($x) => ...` is the
                // `arrow_function` above.
                | "anonymous_function"
                // Ruby
                | "method"
                | "singleton_method"
                // Rust
                | "function_item"
                | "closure_expression"
                // Java / Go / C#
                | "method_declaration"
                | "constructor_declaration"
                // Go
                | "func_literal"
                | "method_declaration_go"
                // Kotlin / Swift
                | "lambda_literal"
        ) {
            return Some(node);
        }
        node = node.parent()?;
    }
}

/// Is `name` a parameter of this function?
fn is_parameter(function: Node<'_>, source: &str, name: &str) -> bool {
    let Some(parameters) = function
        .child_by_field_name("parameters")
        .or_else(|| function.child_by_field_name("parameter"))
    else {
        return false;
    };
    let mut named = false;
    let mut any_identifier = false;
    walk(parameters, &mut |node| {
        if matches!(
            node.kind(),
            "formal_parameter" | "parameter" | "required_parameter" | "parameter_declaration"
        ) {
            if let Some(declared) = node
                .child_by_field_name("name")
                .or_else(|| node.child_by_field_name("pattern"))
            {
                if text(declared, source) == name {
                    named = true;
                }
            }
        }
        if (is_identifier_kind(node.kind())
            || node.kind() == "shorthand_property_identifier_pattern")
            && text(node, source) == name
        {
            any_identifier = true;
        }
    });
    // The declared name is authoritative where the grammar exposes one. Falling
    // back to any identifier over-approximates toward reporting, which is the
    // safe direction for a grammar that does not.
    named || any_identifier
}

/// Find what `name` was assigned, searching the function then the whole file.
///
/// A module-level `const X = "..."` is the common shape for a constant used
/// inside a function, so the search widens rather than giving up at the
/// function boundary.
/// The literal string an expression evaluates to, when one can be named.
///
/// A narrower question than taint, and answered narrowly: a literal, a name
/// bound to one, or a configuration lookup the target's own `.properties`
/// files answer. Anything else is `None`, and `None` means the caller must
/// not claim to know the value.
///
/// This exists because some rules are about *which* value reached the sink
/// rather than who chose it. `MessageDigest.getInstance(algorithm)` is a
/// defect when `algorithm` is MD5 and correct when it is SHA-256, and the
/// name is frequently not written at the call site at all.
pub fn resolve_string_value(
    node: Node<'_>,
    source: &str,
    function: Option<Node<'_>>,
    config: &super::config_values::ProjectConfig,
) -> Option<String> {
    resolve_string_with_depth(node, source, function, config, 0)
}

/// Property accessors whose first argument names a configuration key.
///
/// `getProperty` is `java.util.Properties` and `System`; `getString` is
/// `ResourceBundle` and Commons Configuration. Both take the key first and an
/// optional fallback second, which is the shape this reads.
const CONFIG_LOOKUPS: &[&str] = &["getProperty", "getString", "getRequiredProperty"];

fn resolve_string_with_depth(
    node: Node<'_>,
    source: &str,
    function: Option<Node<'_>>,
    config: &super::config_values::ProjectConfig,
    depth: usize,
) -> Option<String> {
    if depth > MAX_RESOLUTION_DEPTH {
        return None;
    }
    let node = unwrap_expression(node);
    let kind = node.kind();

    if is_literal_kind(kind) && !is_interpolated(node) {
        return unquote(text(node, source));
    }

    if is_call_kind(kind) {
        let name = called_name(node, source)?;
        if !CONFIG_LOOKUPS.contains(&name) {
            return None;
        }
        let arguments = own_arguments(node);
        let key =
            resolve_string_with_depth(*arguments.first()?, source, function, config, depth + 1)?;
        // The file wins over the literal default, because the file is what
        // runs. Reading the default as the answer is how a scanner reports
        // SHA-512 for an application that ships MD5.
        if let Some(configured) = config.get(&key) {
            return Some(configured.to_string());
        }
        // No file defines it, so the default is what the call returns.
        return arguments.get(1).and_then(|fallback| {
            resolve_string_with_depth(*fallback, source, function, config, depth + 1)
        });
    }

    if is_identifier_kind(kind) {
        let name = text(node, source);
        let function = function?;
        // Exactly one reaching definition, or the value is not knowable: a
        // name assigned on two branches has two values and this answers with
        // neither.
        let before = node.start_byte();
        let mut definitions = bindings_of(function, source, name, None, before);
        if definitions.is_empty() {
            let mut root = function;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            definitions = bindings_of(root, source, name, None, before);
        }
        let [only] = definitions.as_slice() else {
            return None;
        };
        return resolve_string_with_depth(only.value, source, Some(function), config, depth + 1);
    }

    None
}

/// A string literal's contents, or `None` when it is not one.
///
/// Escapes are left as written. An algorithm name has none, and inventing an
/// unescaping would mean claiming to know a value the source did not spell.
fn unquote(literal: &str) -> Option<String> {
    let mut chars = literal.chars();
    let open = chars.next()?;
    if !matches!(open, '"' | '\'') {
        return None;
    }
    let rest = chars.as_str();
    let inner = rest.strip_suffix(open)?;
    (!inner.contains('\\')).then(|| inner.to_string())
}

/// The expression this node binds to `name`, if it binds one.
///
/// One place for every way the supported grammars write "this name now holds
/// this value", so taint resolution and value resolution cannot drift apart
/// about what counts as a definition.
fn bound_value<'tree>(node: Node<'tree>, source: &str, name: &str) -> Option<Node<'tree>> {
    match node.kind() {
        // JavaScript, Java
        "variable_declarator" => {
            let target = node.child_by_field_name("name")?;
            let value = node.child_by_field_name("value")?;
            if text(target, source) == name {
                return Some(value);
            }
            destructured(target, value, source, name)
        }
        // C / C++ (`int x = expr;`)
        "init_declarator" => node
            .child_by_field_name("declarator")
            .filter(|target| text(*target, source) == name)
            .and(node.child_by_field_name("value")),
        // Go `var x = expr` / `const x = expr`
        "var_spec" | "const_spec" => node
            .child_by_field_name("name")
            .filter(|target| text(*target, source) == name)
            .and(node.child_by_field_name("value")),
        // Rust `let`, `const`, `static`
        "let_declaration" => node
            .child_by_field_name("pattern")
            .filter(|target| text(*target, source) == name)
            .and(node.child_by_field_name("value")),
        "const_item" | "static_item" => node
            .child_by_field_name("name")
            .filter(|target| text(*target, source) == name)
            .and(node.child_by_field_name("value")),
        // Kotlin / Swift `val x = expr` / `let x = expr`
        "property_declaration" => node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("pattern"))
            .filter(|target| text(*target, source) == name)
            .and(node.child_by_field_name("value")),
        // Python, Go (`=` and `:=`), PHP (`$x = expr`)
        // `x += y` keeps what `x` held. Java and C# spell it as an
        // `assignment_expression`, and `added_values` reads it.
        "assignment" | "assignment_expression" | "short_var_declaration"
            if !is_compound_assignment(node, source) =>
        {
            let target = node.child_by_field_name("left")?;
            let value = node.child_by_field_name("right")?;
            if text(target, source) == name {
                return Some(value);
            }
            destructured(target, value, source, name)
        }
        // A loop variable is bound to an element of what it iterates.
        // `for (Cookie c : request.getCookies())` makes `c` as attacker-chosen
        // as the array it was drawn from. Java's C-style `for_statement` labels
        // neither side, so it falls through this arm without matching.
        "enhanced_for_statement"
        | "for_in_statement"
        | "for_each_statement"
        | "for_statement"
        | "range_clause" => node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("left"))
            .filter(|target| text(*target, source) == name)
            .and(
                node.child_by_field_name("value")
                    .or_else(|| node.child_by_field_name("right")),
            ),
        _ => None,
    }
}

/// `const { id } = req.params`, `a, b = first, second`.
fn destructured<'tree>(
    target: Node<'tree>,
    value: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    if !matches!(
        target.kind(),
        "object_pattern" | "array_pattern" | "pattern_list" | "tuple_pattern" | "list_pattern"
    ) {
        return None;
    }
    let names = |node: Node<'tree>| {
        let mut found = false;
        walk(node, &mut |child| {
            found |= matches!(
                child.kind(),
                "identifier" | "shorthand_property_identifier_pattern"
            ) && text(child, source) == name;
        });
        found
    };
    let mut cursor = target.walk();
    let position = target.named_children(&mut cursor).position(names)?;
    // Two lists of the same length pair up; anything else taints together.
    let paired = matches!(value.kind(), "expression_list" | "tuple" | "list" | "array")
        && target.kind() != "object_pattern"
        && value.named_child_count() == target.named_child_count();
    if paired {
        value.named_child(position as _)
    } else {
        Some(value)
    }
}

/// Is this assignment `+=` or one of its relatives, rather than `=`?
fn is_compound_assignment(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|operator| !matches!(text(operator, source), "=" | ":="))
}

/// Methods that put their arguments into the container they are called on.
const ADDING_METHODS: &[&str] = &[
    "append",
    "appendleft",
    "extend",
    "insert",
    "add",
    "push",
    "unshift",
    "set",
    "setdefault",
    "update",
    "put",
];

/// A value this node adds to what `name` already holds, and the key it is
/// stored under when that is a literal.
///
/// `cmd += user` and `argv.append(user)` leave the earlier contents in place.
/// Reading only plain assignments made `cmd = "ls "; cmd += user` a constant,
/// and cleared the command injection.
fn added_values<'tree, 'a>(
    node: Node<'tree>,
    source: &'a str,
    name: &str,
) -> Vec<(Option<&'a str>, Node<'tree>)> {
    let value = |field: &str| node.child_by_field_name(field);
    match node.kind() {
        "augmented_assignment" | "augmented_assignment_expression" | "assignment_expression"
            if value("left").is_some_and(|target| text(target, source) == name)
                && (node.kind() != "assignment_expression"
                    || is_compound_assignment(node, source)) =>
        {
            value("right")
                .map(|value| (None, value))
                .into_iter()
                .collect()
        }
        "assignment" | "assignment_expression" if is_dynamic(node) => {
            let Some((target, stored)) = value("left").zip(value("right")) else {
                return Vec::new();
            };
            let holds = matches!(
                target.kind(),
                "subscript" | "subscript_expression" | "member_expression" | "attribute"
            ) && member_object(target)
                .is_some_and(|object| text(object, source) == name);
            if holds {
                vec![(literal_key(target, source), stored)]
            } else {
                Vec::new()
            }
        }
        "call" | "call_expression" if is_dynamic(node) => {
            let adds = called_name(node, source)
                .is_some_and(|method| ADDING_METHODS.contains(&method))
                && call_receiver(node).is_some_and(|receiver| text(receiver, source) == name);
            if adds {
                own_arguments(node)
                    .into_iter()
                    .map(|value| (None, value))
                    .collect()
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// One statement that decides what a name holds.
#[derive(Clone, Copy)]
pub(super) struct Binding<'tree> {
    /// The assignment or call.
    node: Node<'tree>,
    /// What it stores.
    pub(super) value: Node<'tree>,
    /// Whether the earlier contents are gone afterwards.
    replaces: bool,
}

/// Everything under `region` that gives `name` a value before `before`, in
/// source order. With a `key`, values stored under another literal key are
/// left out.
pub(super) fn bindings_of<'tree>(
    region: Node<'tree>,
    source: &str,
    name: &str,
    key: Option<&str>,
    before: usize,
) -> Vec<Binding<'tree>> {
    let mut bindings = Vec::new();
    walk(region, &mut |node| {
        // A definition after the use cannot be the one that reaches it, and
        // neither can one whose own right-hand side holds the use: `b = run(b)`
        // reads `b` before it writes it.
        if let Some(value) = bound_value(node, source, name) {
            if value.end_byte() <= before {
                bindings.push(Binding {
                    node,
                    value,
                    replaces: true,
                });
            }
        }
        for (stored, value) in added_values(node, source, name) {
            let same_key = key.is_some() && stored == key;
            let other_key = key.is_some() && stored.is_some() && stored != key;
            if value.end_byte() <= before && !other_key {
                bindings.push(Binding {
                    node,
                    value,
                    replaces: same_key,
                });
            }
        }
    });
    // `walk` uses a LIFO stack (visiting siblings in reverse order), so sort
    // definitions into source order before applying overwrites.
    bindings.sort_by_key(|binding| binding.value.start_byte());
    bindings
}

#[allow(clippy::too_many_arguments)]
fn resolve_binding(
    function: Node<'_>,
    source: &str,
    name: &str,
    key: Option<&str>,
    before: usize,
    sink_cwe: Option<&str>,
    depth: usize,
    scope: Scope<'_>,
) -> Taint {
    /// What a scope scan needs to know, grouped so the signature stays legible.
    struct Query<'a> {
        function: Node<'a>,
        source: &'a str,
        name: &'a str,
        /// The literal key being read from `name`, if it is a container.
        key: Option<&'a str>,
        /// A definition after the use cannot be the one that reaches it.
        before: usize,
        sink_cwe: Option<&'a str>,
        depth: usize,
        scope: Scope<'a>,
    }

    fn scan_scope(region: Node<'_>, query: &Query<'_>, result: &mut Option<Taint>) {
        let Query {
            function,
            source,
            name,
            key,
            before,
            sink_cwe,
            depth,
            scope,
        } = *query;
        for binding in bindings_of(region, source, name, key, before) {
            let taint = classify_with_depth(
                binding.value,
                source,
                Some(function),
                sink_cwe,
                depth + 1,
                scope,
            );
            // A reassignment every path runs replaces the earlier binding, so
            // a tainted variable overwritten with a constant is not reported.
            if binding.replaces && is_unconditional_in_function(binding.node, function) {
                *result = Some(taint);
            } else {
                // Any tainted reaching definition wins across branches:
                // over-approximating toward reporting is safe. Something added
                // to a value nothing here defines leaves the rest unknown.
                *result = Some(match *result {
                    Some(existing @ Taint::Tainted { .. }) => existing,
                    Some(previous) => combine(previous, taint),
                    None if binding.replaces => taint,
                    None => combine(Taint::Unknown, taint),
                });
            }
        }
    }

    /// Does every path through `function` run this binding?
    ///
    /// Answered from what is known to be straight-line code, not from a list
    /// of branches: a branch kind missing from such a list would let one arm
    /// erase the taint of another, which hides a real defect. Anything not
    /// named here counts as conditional, and the earlier binding survives.
    fn is_unconditional_in_function(mut node: Node<'_>, function: Node<'_>) -> bool {
        while let Some(parent) = node.parent() {
            if parent.id() == function.id() {
                return true;
            }
            if !matches!(
                parent.kind(),
                // Blocks and function bodies
                "block"
                    | "statement_block"
                    | "compound_statement"
                    | "constructor_body"
                    | "function_body"
                    | "body_statement"
                    | "statements"
                    | "statement_list"
                    // Statements that wrap a binding
                    | "expression_statement"
                    | "local_variable_declaration"
                    | "local_declaration_statement"
                    | "lexical_declaration"
                    | "variable_declaration"
                    | "var_declaration"
                    | "var_spec_list"
                    | "const_declaration"
                    | "declaration"
            ) {
                return false;
            }
            node = parent;
        }
        false
    }

    let query = Query {
        function,
        source,
        name,
        key,
        before,
        sink_cwe,
        depth,
        scope,
    };
    let mut result = None;
    scan_scope(function, &query, &mut result);
    if result.is_none() {
        // Widen to the file for module-level constants.
        let mut root = function;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        scan_scope(root, &query, &mut result);
    }
    result.unwrap_or(Taint::Unknown)
}

/// Turn what the analysis worked out into answers to the falsification gates.
///
/// The gate model treats a finding as a candidate until something tries to
/// disprove it. This is that attempt, written down in the same vocabulary a
/// human reviewer uses, so its reasoning can be checked rather than trusted.
///
/// These are *suggestions*, never decisions. The review form starts from them
/// and a person submits it — the same line the assistant is held to.
pub fn gate_notes(taint: Taint, sink_cwe: Option<&str>) -> Vec<crate::triage::gates::GateNote> {
    use crate::triage::gates::{Gate, GateNote, GateVerdict};

    match taint {
        Taint::Tainted { origin } => vec![GateNote {
            gate: Gate::AttackerControlled,
            verdict: GateVerdict::Survives,
            evidence: match origin {
                Origin::External => "The value reaching this sink traces to a request, argv, or \
                                     another inbound source within the same function."
                    .to_string(),
                Origin::Parameter => "The value reaching this sink traces to a parameter of the \
                                      enclosing function. Whether a caller supplies attacker data \
                                      is not visible from here."
                    .to_string(),
            },
        }],
        Taint::SanitizedElsewhere { by, covers } => vec![GateNote {
            gate: Gate::Sanitized,
            // Survives, not eliminates: sanitization is present and does not
            // cover this weakness, which is the trap worth naming.
            verdict: GateVerdict::Survives,
            evidence: format!(
                "The value passes through `{by}()`, which neutralizes {covers} and not {}. \
                 Sanitization is present on this path but does not cover this sink.",
                sink_cwe.unwrap_or("this weakness")
            ),
        }],
        // Constant and Sanitized never reach a reviewer: the finding is not
        // reported at all, so there is nothing to pre-fill.
        Taint::Constant | Taint::Sanitized { .. } => Vec::new(),
        // Undetermined is a first-class answer, not a quiet pass: the finding
        // stands because a false negative costs more than a false positive, and
        // the reviewer must be told the origin was not resolved.
        Taint::Unknown => vec![GateNote {
            gate: Gate::AttackerControlled,
            verdict: GateVerdict::Unknown,
            evidence: "The value reaching this sink could not be resolved, so whether an \
                       attacker can choose it is undetermined. The finding is reported rather \
                       than suppressed because a false negative in a security scanner is worse \
                       than a false positive."
                .to_string(),
        }],
    }
}

/// Depth-first walk, iterative so a deeply nested file cannot exhaust the stack.
/// Visit every node under `root`.
///
/// Generic in the tree's lifetime so a caller may keep the nodes it finds;
/// `Node<'_>` on both sides would tie them to the closure body.
fn walk<'tree>(root: Node<'tree>, visit: &mut impl FnMut(Node<'tree>)) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        visit(node);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanners::syntax;

    /// Classify the argument of the call containing `needle`.
    fn taint_of(source: &str, language: &str, needle: &str) -> Taint {
        taint_for_cwe(source, language, needle, None)
    }

    /// As above, but stating the weakness class the sink describes — which is
    /// what decides whether a transform counts as sanitizing it.
    fn taint_for_cwe(source: &str, language: &str, needle: &str, cwe: Option<&str>) -> Taint {
        let offset = source.find(needle).expect("needle present in fixture");
        syntax::parse(source, language).taint_at(source, offset, cwe, Scope::default())
    }

    /// The reading the gated rules use: is this provably the text a request
    /// carried?
    fn strict_taint_of(source: &str, language: &str, needle: &str) -> Taint {
        let offset = source.find(needle).expect("needle present in fixture");
        syntax::parse(source, language).taint_at(source, offset, None, Scope::strict())
    }

    #[test]
    fn a_bracket_chain_is_the_same_request_member_as_a_dotted_one() {
        // `req['query']['name']` and `req.query.name` name the same value, and
        // the strict reading saw only the dotted one, so the gated rules kept
        // quiet about every bracket access.
        for (language, dotted, bracketed) in [
            ("javascript", "req.query.name", "req['query']['name']"),
            ("javascript", "req.params.id", "req[\"params\"][\"id\"]"),
            ("javascript", "req.headers.host", "req['headers']['host']"),
            (
                "javascript",
                "req.cookies.session",
                "req['cookies']['session']",
            ),
            ("javascript", "req.body.email", "req[\"body\"][\"email\"]"),
            ("javascript", "req.query.name", "(req?.query).name"),
            ("typescript", "req.query.name", "req!.query!.name"),
            ("python", "request.args.name", "request.args['name']"),
            ("python", "request.form.email", "request.form['email']"),
            ("python", "request.headers.host", "request.headers['host']"),
        ] {
            let page = |value: &str| match language {
                "python" => (
                    format!("def page():\n    return make_response({value})\n"),
                    "make_response(",
                ),
                _ => (
                    format!("app.get('/', (req, res) => {{ res.send({value}); }});\n"),
                    "res.send(",
                ),
            };
            let (dotted_source, sink) = page(dotted);
            let expected = strict_taint_of(&dotted_source, language, sink);
            assert_eq!(
                expected,
                Taint::Tainted {
                    origin: Origin::External
                },
                "{dotted}"
            );
            let (bracketed_source, _) = page(bracketed);
            assert_eq!(
                strict_taint_of(&bracketed_source, language, sink),
                expected,
                "{bracketed}"
            );
        }
    }

    #[test]
    fn a_dynamic_index_into_a_request_member_is_request_input() {
        // `req.query[key]` is whatever the request's query holds under `key`,
        // so it is request text whoever names the key. `req[key]` is not: no
        // request member is named, and nothing may be guessed.
        for (language, value) in [
            ("javascript", "req.query[key]"),
            ("javascript", "req['body'][key]"),
            ("javascript", "req.query[key].toString()"),
            ("javascript", "ctx.request.query[key]"),
            ("typescript", "req.query[key]!.toString()"),
            ("python", "request.args[key]"),
            ("python", "request.form[key]"),
        ] {
            let (source, sink) = match language {
                "python" => (
                    format!("def page():\n    return make_response({value})\n"),
                    "make_response(",
                ),
                _ => (
                    format!("app.get('/', (req, res) => {{ res.send({value}); }});\n"),
                    "res.send(",
                ),
            };
            assert_eq!(
                strict_taint_of(&source, language, sink),
                Taint::Tainted {
                    origin: Origin::External
                },
                "{value}"
            );
        }
        let source = "app.get('/', (req, res) => { res.send(req[key]); });\n";
        assert_ne!(
            strict_taint_of(source, "javascript", "res.send("),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    // ------------------------------------------------- overwrites and branches

    /// A binding inside a branch may not run, so it must not erase the tainted
    /// binding beside it. Every case ends with a constant on the last arm.
    #[test]
    fn an_overwrite_on_one_branch_does_not_clear_taint() {
        let cases = [
            (
                "java switch statement",
                "java",
                "class T { void f(HttpServletRequest request, int k) { String p = request.getParameter(\"p\"); String b = \"x\"; switch (k) { case 1: b = p; break; default: b = \"safe\"; break; } sink(b); } }",
            ),
            (
                "java switch rule",
                "java",
                "class T { void f(HttpServletRequest request, int k) { String p = request.getParameter(\"p\"); String b = \"x\"; switch (k) { case 1 -> b = p; default -> b = \"safe\"; } sink(b); } }",
            ),
            (
                "java try with resources",
                "java",
                "class T { void f(HttpServletRequest request) { String b = request.getParameter(\"p\"); try (R r = open()) { b = \"safe\"; } catch (Exception e) {} sink(b); } }",
            ),
            (
                "javascript switch",
                "javascript",
                "function f(req) { let b = \"x\"; switch (req.query.k) { case \"1\": b = req.query.p; break; default: b = \"safe\"; } sink(b); }",
            ),
            (
                "javascript short circuit",
                "javascript",
                "function f(req, k) { let b = req.query.p; k && (b = \"safe\"); sink(b); }",
            ),
            (
                "python match",
                "python",
                "def f(k):\n    b = request.args.get('p')\n    match k:\n        case 1:\n            b = 'safe'\n    sink(b)\n",
            ),
        ];
        for (label, language, source) in cases {
            assert!(
                matches!(taint_of(source, language, "sink("), Taint::Tainted { .. }),
                "{label}: {:?}",
                taint_of(source, language, "sink(")
            );
        }
    }

    /// Adding to a value keeps what was added. Each of these was read as a
    /// constant, or lost track of the request, and hid a real defect.
    #[test]
    fn a_value_added_in_place_is_followed() {
        for (language, source) in [
            ("python", "def f():\n    c = 'ls '\n    c += request.args['p']\n    sink(c)\n"),
            ("python", "def f():\n    c = ['sh', '-c']\n    c.append(request.args['p'])\n    sink(c)\n"),
            ("python", "def f():\n    c = {'a': 'x'}\n    c['b'] = request.args['p']\n    sink(c['b'])\n"),
            ("python", "def f():\n    sink('x ' f\"{request.args['p']}\")\n"),
            ("python", "def f(ok):\n    sink(request.args['p'] if ok else 'x')\n"),
            ("javascript", "function f(req) { let c = 'ls '; c += req.query.p; sink(c); }"),
            ("javascript", "function f(req) { const c = ['-c']; c.push(req.query.p); sink(c); }"),
            ("javascript", "function f(req) { const { p } = req.query; sink(`ls ${p}`); }"),
            ("java", "class T { void f(HttpServletRequest request) { String c = request.getParameter(\"p\"); c += \" x\"; sink(c); } }"),
        ] {
            assert_eq!(
                taint_of(source, language, "sink("),
                Taint::Tainted {
                    origin: Origin::External
                },
                "{language}: {source}"
            );
        }
    }

    #[test]
    fn a_value_stored_under_another_key_is_not_this_one() {
        let source = "def f():\n    c = {}\n    c['a'] = 'x'\n    c['b'] = request.args['p']\n    sink(c['a'])\n";
        assert_eq!(taint_of(source, "python", "sink("), Taint::Unknown);
    }

    /// `query` and `params` are everyday names. What the function assigns them
    /// decides, and the convention applies only when it does not say.
    #[test]
    fn an_everyday_name_is_input_only_when_nothing_defines_it() {
        for (source, language) in [
            (
                "def f():\n    query = 'SELECT 1'\n    sink(query)\n",
                "python",
            ),
            (
                "function f() { const params = 'x'; sink(params); }",
                "javascript",
            ),
        ] {
            assert_eq!(taint_of(source, language, "sink("), Taint::Constant);
        }
        assert_eq!(
            taint_of("function f() { sink(params.id); }", "javascript", "sink("),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_route_handler_is_called_with_text_from_the_url() {
        let external = Taint::Tainted {
            origin: Origin::External,
        };
        let view = "@app.route('/u/<name>')\ndef f(name):\n    sink(name)\n";
        assert_eq!(taint_of(view, "python", "sink("), external);
        let number = "@app.route('/u/<int:n>')\ndef f(n):\n    sink(n)\n";
        assert!(matches!(
            taint_for_cwe(number, "python", "sink(", Some("CWE-89")),
            Taint::Sanitized { .. }
        ));
        let supplied = "@app.get('/u')\ndef f(db = Depends(get_db)):\n    sink(db)\n";
        assert_ne!(taint_of(supplied, "python", "sink("), external);
        let plain = "def f(name):\n    sink(name)\n";
        assert_ne!(taint_of(plain, "python", "sink("), external);
    }

    #[test]
    fn a_generic_name_is_a_sanitizer_only_on_its_library() {
        let source = "def f():\n    sink(clean(request.args['p']))\n";
        assert!(matches!(
            taint_for_cwe(source, "python", "sink(", Some("CWE-79")),
            Taint::Tainted { .. }
        ));
        let library = "def f():\n    sink(bleach.clean(request.args['p']))\n";
        assert!(matches!(
            taint_for_cwe(library, "python", "sink(", Some("CWE-79")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn a_straight_line_overwrite_still_clears_taint() {
        let cases = [
            ("java", "class T { void f(HttpServletRequest request) { String b = request.getParameter(\"p\"); b = \"safe\"; sink(b); } }"),
            ("java", "class T { void f(HttpServletRequest request) { String b = request.getParameter(\"p\"); { b = \"safe\"; } sink(b); } }"),
            ("javascript", "function f(req) { let b = req.query.p; b = \"safe\"; sink(b); }"),
            ("python", "def f():\n    b = request.args.get('p')\n    b = 'safe'\n    sink(b)\n"),
        ];
        for (language, source) in cases {
            assert_eq!(
                taint_of(source, language, "sink("),
                Taint::Constant,
                "{language}: {source}"
            );
        }
    }

    /// The right-hand side runs before the assignment, so the name it reads
    /// still holds the earlier value.
    #[test]
    fn an_assignment_does_not_overwrite_the_value_it_reads() {
        for (language, source) in [
            ("java", "class T { void f(HttpServletRequest request) { String b = request.getParameter(\"p\"); b = sink(b); } }"),
            ("javascript", "function f(req) { let b = req.query.p; b = sink(b); }"),
            ("python", "def f():\n    b = request.args.get('p')\n    b = sink(b)\n"),
        ] {
            assert!(
                matches!(taint_of(source, language, "sink("), Taint::Tainted { .. }),
                "{language}: {:?}",
                taint_of(source, language, "sink(")
            );
        }
    }

    // ------------------------------------------------------------ constants

    #[test]
    fn a_string_literal_argument_is_constant() {
        assert_eq!(
            taint_of("eval(\"2 + 2\");\n", "javascript", "eval("),
            Taint::Constant
        );
        assert_eq!(
            taint_of("eval('2 + 2')\n", "python", "eval("),
            Taint::Constant
        );
    }

    #[test]
    fn a_number_argument_is_constant() {
        assert_eq!(
            taint_of("eval(42);\n", "javascript", "eval("),
            Taint::Constant
        );
    }

    #[test]
    fn a_name_bound_to_a_literal_is_constant() {
        let source = "const EXPRESSION = \"1 + 1\";\nfunction f() { return eval(EXPRESSION); }\n";
        assert_eq!(taint_of(source, "javascript", "eval("), Taint::Constant);
    }

    #[test]
    fn two_constants_combine_to_a_constant() {
        let source = "function f() { return eval(\"1\" + \"2\"); }\n";
        assert_eq!(taint_of(source, "javascript", "eval("), Taint::Constant);
    }

    #[test]
    fn a_template_with_nothing_substituted_is_constant() {
        let source = "function f() { return eval(`2 + 2`); }\n";
        assert_eq!(taint_of(source, "javascript", "eval("), Taint::Constant);
    }

    // -------------------------------------------------------------- tainted

    #[test]
    fn a_parameter_is_tainted() {
        let source = "function render(userInput) { return eval(userInput); }\n";
        assert_eq!(
            taint_of(source, "javascript", "eval("),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );

        let python = "def compute(expression):\n    return eval(expression)\n";
        assert_eq!(
            taint_of(python, "python", "eval("),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );
    }

    #[test]
    fn request_data_is_tainted() {
        let source = "function h(req) { return eval(req.body.expr); }\n";
        assert_eq!(
            taint_of(source, "javascript", "eval("),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_name_bound_to_request_data_is_tainted() {
        let source = "function h(req) { const e = req.body.expr; return eval(e); }\n";
        assert_eq!(
            taint_of(source, "javascript", "eval("),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_reading_call_is_tainted() {
        let python = "def f():\n    return eval(input())\n";
        assert_eq!(
            taint_of(python, "python", "eval("),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_constant_combined_with_a_parameter_is_tainted() {
        // Concatenating a literal onto attacker input does not sanitize it.
        let source = "function f(userInput) { return eval(\"x = \" + userInput); }\n";
        assert_eq!(
            taint_of(source, "javascript", "eval("),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );
    }

    // -------------------------------------------------------------- unknown

    #[test]
    fn an_interpolated_string_is_not_constant() {
        // The bug this guards: an f-string parses as a `string` node, so
        // treating string nodes as constant dropped SQL-injection findings —
        // the exact case the rule exists for.
        let python = "def f(user_id):\n    cursor.execute(f\"SELECT * WHERE id={user_id}\")\n";
        assert_ne!(taint_of(python, "python", "execute("), Taint::Constant);

        let js = "function f(x) { return eval(`value ${x}`); }\n";
        assert_ne!(taint_of(js, "javascript", "eval("), Taint::Constant);
    }

    #[test]
    fn an_unresolvable_name_stays_unknown_so_the_finding_stands() {
        // No enclosing function, no binding in the file. Guessing either way
        // would be wrong; reporting is the safe direction.
        assert_eq!(
            taint_of("eval(mystery);\n", "javascript", "eval("),
            Taint::Unknown
        );
    }

    #[test]
    fn a_call_returning_an_unknown_value_stays_unknown() {
        let source = "function f() { return eval(compute()); }\n";
        assert_eq!(taint_of(source, "javascript", "eval("), Taint::Unknown);
    }

    #[test]
    fn a_language_with_no_grammar_is_unknown() {
        // Without a parse there is nothing to reason about, and every match
        // must stand.
        assert_eq!(taint_of("eval('x')\n", "cobol", "eval("), Taint::Unknown);
    }

    #[test]
    fn a_match_that_is_not_a_call_argument_is_unknown() {
        // Most rules do not describe a call argument at all. They have no
        // enclosing call, so the analysis abstains rather than suppressing.
        let source = "const password = \"hunter2istheexample\";\n";
        assert_eq!(taint_of(source, "javascript", "password"), Taint::Unknown);
    }

    // ---------------------------------------------------------------- bounds

    #[test]
    fn a_long_assignment_chain_terminates() {
        // A scan target can define a chain as long as it likes; the walk must
        // terminate the way the parsers do.
        let mut source = String::from("function f() {\n");
        source.push_str("  const v0 = \"seed\";\n");
        for i in 1..200 {
            source.push_str(&format!("  const v{i} = v{};\n", i - 1));
        }
        source.push_str("  return eval(v199);\n}\n");
        // Any answer is acceptable; hanging or overflowing is not.
        let _ = taint_of(&source, "javascript", "eval(");
    }

    #[test]
    fn a_self_referential_binding_does_not_loop_forever() {
        let source = "function f() { let x = x; return eval(x); }\n";
        let _ = taint_of(source, "javascript", "eval(");
    }

    #[test]
    fn deeply_nested_input_does_not_exhaust_the_stack() {
        let source = format!(
            "function f() {{ return eval({}1{}); }}\n",
            "(".repeat(5_000),
            ")".repeat(5_000)
        );
        let _ = taint_of(&source, "javascript", "eval(");
    }

    // ------------------------------------------------------------ sanitizers

    #[test]
    fn a_sanitizer_matched_to_the_sink_neutralizes_it() {
        // parseInt cannot return anything carrying code.
        let source = "function f(userInput) { return eval(parseInt(userInput, 10)); }\n";
        assert!(matches!(
            taint_for_cwe(source, "javascript", "eval(", Some("CWE-95")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn a_sanitizer_for_a_different_weakness_does_not_excuse_the_sink() {
        // The property that makes this feature safe rather than dangerous.
        // escapeHtml neutralizes markup and does nothing about code execution,
        // so this is still a live RCE and must not be suppressed.
        let source = "function f(userInput) { return eval(escapeHtml(userInput)); }\n";
        let taint = taint_for_cwe(source, "javascript", "eval(", Some("CWE-95"));
        assert!(
            !matches!(taint, Taint::Sanitized { .. } | Taint::Constant),
            "escapeHtml must not excuse a code-execution sink, got {taint:?}"
        );
    }

    #[test]
    fn the_same_sanitizer_does_excuse_the_sink_it_covers() {
        // The mirror of the test above: escapeHtml is genuine protection for
        // an XSS sink, and recognising it there is the whole point.
        let source = "function f(userInput) { return render(escapeHtml(userInput)); }\n";
        assert!(matches!(
            taint_for_cwe(source, "javascript", "render(", Some("CWE-79")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn shell_quoting_covers_command_injection_and_nothing_else() {
        let source = "import shlex\ndef f(user):\n    return os.system(shlex.quote(user))\n";
        assert!(matches!(
            taint_for_cwe(source, "python", "system(", Some("CWE-78")),
            Taint::Sanitized { .. }
        ));
        // The same call is not protection against code execution.
        assert!(!matches!(
            taint_for_cwe(source, "python", "system(", Some("CWE-95")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn a_sink_with_no_weakness_class_is_never_sanitized() {
        // Without a CWE there is nothing to match against, so no transform can
        // be shown to neutralize it. Abstaining keeps the finding.
        let source = "function f(userInput) { return eval(parseInt(userInput)); }\n";
        assert!(!matches!(
            taint_for_cwe(source, "javascript", "eval(", None),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn sanitizing_happens_even_when_the_inner_value_is_attacker_controlled() {
        // The inner read is tainted; the coercion is what matters.
        let source = "def f():\n    return eval(int(input()))\n";
        assert!(matches!(
            taint_for_cwe(source, "python", "eval(", Some("CWE-95")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn a_sanitized_value_concatenated_with_a_constant_stays_sanitized() {
        let source = "function f(u) { return eval(\"x=\" + parseInt(u)); }\n";
        assert!(matches!(
            taint_for_cwe(source, "javascript", "eval(", Some("CWE-95")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn a_sanitized_value_concatenated_with_tainted_input_is_tainted() {
        // Sanitizing one half of a concatenation protects nothing.
        let source = "function f(u) { return eval(parseInt(u) + u); }\n";
        assert_eq!(
            taint_for_cwe(source, "javascript", "eval(", Some("CWE-95")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );
    }

    #[test]
    fn an_unrecognised_transform_is_not_treated_as_protection() {
        // A function named like a sanitizer but not on the list must not be
        // assumed to do anything. Guessing here is a false negative.
        let source = "function f(u) { return eval(makeSafe(u)); }\n";
        assert!(!matches!(
            taint_for_cwe(source, "javascript", "eval(", Some("CWE-95")),
            Taint::Sanitized { .. }
        ));
    }

    #[test]
    fn every_sanitizer_declares_at_least_one_weakness_class() {
        // An entry covering nothing can never match, which would be a silently
        // dead table row rather than an error.
        for entry in SANITIZERS {
            assert!(
                !entry.neutralizes.is_empty(),
                "{} neutralizes nothing",
                entry.name
            );
        }
    }

    // ---------------------------------------------------------- gate notes

    #[test]
    fn a_mismatched_sanitizer_is_reported_rather_than_ignored() {
        // The most useful thing the analysis can say: sanitization is present
        // on this path and does not cover this sink. Someone wrote that call
        // believing it made the line safe.
        let source = "function f(u) { return eval(escapeHtml(u)); }\n";
        let taint = taint_for_cwe(source, "javascript", "eval(", Some("CWE-95"));
        assert!(
            matches!(
                taint,
                Taint::SanitizedElsewhere {
                    by: "escapeHtml",
                    ..
                }
            ),
            "got {taint:?}"
        );
    }

    #[test]
    fn a_mismatched_sanitizer_answers_the_sanitized_gate_without_eliminating() {
        use crate::triage::gates::{Gate, GateVerdict};
        let taint = Taint::SanitizedElsewhere {
            by: "escapeHtml",
            covers: "CWE-79",
        };
        let notes = gate_notes(taint, Some("CWE-95"));
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].gate, Gate::Sanitized);
        // Survives, not eliminates: sanitization that does not cover the sink
        // must never read as a reason to dismiss the finding.
        assert_eq!(notes[0].verdict, GateVerdict::Survives);
        assert!(notes[0].evidence.contains("escapeHtml"));
        assert!(notes[0].evidence.contains("CWE-79"));
        assert!(notes[0].evidence.contains("CWE-95"));
    }

    #[test]
    fn tainted_input_answers_the_attacker_controlled_gate() {
        use crate::triage::gates::{Gate, GateVerdict};
        let notes = gate_notes(
            Taint::Tainted {
                origin: Origin::Parameter,
            },
            Some("CWE-95"),
        );
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].gate, Gate::AttackerControlled);
        assert_eq!(notes[0].verdict, GateVerdict::Survives);
        assert!(!notes[0].evidence.is_empty());
    }

    #[test]
    fn a_suppressed_finding_contributes_no_gate_notes() {
        // Constant and Sanitized never reach a reviewer, so there is nothing
        // to pre-fill and nothing to explain.
        assert!(gate_notes(Taint::Constant, Some("CWE-95")).is_empty());
        assert!(gate_notes(Taint::Sanitized { by: "parseInt" }, Some("CWE-95")).is_empty());
    }

    #[test]
    fn an_undetermined_value_is_recorded_as_unknown_not_a_quiet_pass() {
        use crate::triage::gates::{Gate, GateVerdict};
        // Abstaining must not read as a clean pass: the finding stands, so the
        // reviewer is told the attacker-controlled question was never answered.
        let notes = gate_notes(Taint::Unknown, Some("CWE-95"));
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].gate, Gate::AttackerControlled);
        assert_eq!(notes[0].verdict, GateVerdict::Unknown);
        assert!(!notes[0].evidence.is_empty());
    }

    #[test]
    fn no_note_ever_claims_to_eliminate_a_finding() {
        use crate::triage::gates::GateVerdict;
        // The machine argues; the human decides. An eliminating verdict is a
        // dismissal, and the review model requires a person to make one.
        for taint in [
            Taint::Tainted {
                origin: Origin::Parameter,
            },
            Taint::Unknown,
            Taint::Constant,
            Taint::Sanitized { by: "parseInt" },
            Taint::SanitizedElsewhere {
                by: "escapeHtml",
                covers: "CWE-79",
            },
        ] {
            for note in gate_notes(taint, Some("CWE-95")) {
                assert_ne!(
                    note.verdict,
                    GateVerdict::Eliminates,
                    "{taint:?} produced an eliminating verdict"
                );
            }
        }
    }

    // --------------------------------------------------- chains and languages

    #[test]
    fn a_fluent_chain_is_judged_by_every_argument_in_it() {
        // Command::new("sh") is flagged for spawning a shell, but the value an
        // attacker chooses arrives later. Reading only the first call saw
        // "sh", called it constant, and dropped the finding.
        let tainted =
            "fn run(user: &str) {\n    Command::new(\"sh\").arg(\"-lc\").arg(user).status();\n}\n";
        assert_eq!(
            taint_for_cwe(tainted, "rust", "Command::new", Some("CWE-78")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );

        let fixed = "fn run() {\n    Command::new(\"sh\").arg(\"-lc\").arg(\"ls\").status();\n}\n";
        assert_eq!(
            taint_for_cwe(fixed, "rust", "Command::new", Some("CWE-78")),
            Taint::Constant
        );
    }

    #[test]
    fn java_chains_through_its_receiver() {
        let tainted =
            "class A { void f(String userInput) { Runtime.getRuntime().exec(userInput); } }";
        assert_eq!(
            taint_for_cwe(tainted, "java", "Runtime.getRuntime", Some("CWE-78")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );

        let fixed = "class A { void f() { Runtime.getRuntime().exec(\"ls -la\"); } }";
        assert_eq!(
            taint_for_cwe(fixed, "java", "Runtime.getRuntime", Some("CWE-78")),
            Taint::Constant
        );
    }

    #[test]
    fn go_reads_arguments_beyond_the_first() {
        // exec.Command("sh", "-c", user): the danger is the third argument.
        let tainted = "package main\nfunc f(user string) { exec.Command(\"sh\", \"-c\", user) }\n";
        assert_eq!(
            taint_for_cwe(tainted, "go", "exec.Command", Some("CWE-78")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );

        let fixed = "package main\nfunc f() { exec.Command(\"sh\", \"-c\", \"ls\") }\n";
        assert_eq!(
            taint_for_cwe(fixed, "go", "exec.Command", Some("CWE-78")),
            Taint::Constant
        );
    }

    #[test]
    fn a_keyword_argument_is_judged_by_its_value() {
        // `shell=True` is configuration, not data. Reading it as undetermined
        // kept every subprocess finding the analysis had actually cleared.
        let source = "import subprocess\ndef f():\n    subprocess.run(\"ls -la\", shell=True)\n";
        assert_eq!(
            taint_for_cwe(source, "python", "subprocess.run", Some("CWE-78")),
            Taint::Constant
        );
    }

    #[test]
    fn a_call_in_argument_position_does_not_extend_the_chain() {
        // eval(escapeHtml(u)) must classify escapeHtml as an argument, not walk
        // into it as though it were a chained call.
        let source = "function f(u) { return eval(escapeHtml(u)); }\n";
        assert!(matches!(
            taint_for_cwe(source, "javascript", "eval(", Some("CWE-95")),
            Taint::SanitizedElsewhere { .. }
        ));
    }

    #[test]
    fn one_tainted_argument_taints_the_whole_call() {
        let source = "function f(u) { return exec(\"prefix\", u, \"suffix\"); }\n";
        assert_eq!(
            taint_for_cwe(source, "javascript", "exec(", Some("CWE-78")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );
    }

    #[test]
    fn a_type_name_is_not_mistaken_for_a_parameter() {
        // `String userInput` puts two identifiers in the parameter list. A
        // variable called String must not read as attacker-controlled.
        let source = "class A { void f(String userInput) { exec(String); } }";
        assert_ne!(
            taint_for_cwe(source, "java", "exec(", Some("CWE-78")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );
    }

    // ---------------------------------------------------------------- origin

    #[test]
    fn java_formal_parameters_keep_request_origin_precedence() {
        for (name, origin) in [
            ("command", Origin::Parameter),
            ("request", Origin::External),
        ] {
            let source = format!(
                "class Command {{ void run(String {name}) {{ Runtime.getRuntime().exec({name}); }} }}"
            );
            assert_eq!(
                taint_for_cwe(&source, "java", "exec(", Some("CWE-78")),
                Taint::Tainted { origin }
            );
        }
    }

    #[test]
    fn a_parameter_and_a_request_are_distinguished() {
        // The distinction that decides whether SSRF and path traversal are
        // reportable at all.
        let parameter = "function f(url) { return fetch(url); }\n";
        assert_eq!(
            taint_for_cwe(parameter, "javascript", "fetch(", Some("CWE-918")),
            Taint::Tainted {
                origin: Origin::Parameter
            }
        );

        let request = "function f(req) { return fetch(req.query.target); }\n";
        assert_eq!(
            taint_for_cwe(request, "javascript", "fetch(", Some("CWE-918")),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn only_some_weakness_classes_need_an_external_origin() {
        // Evaluating a caller-supplied string is the defect whoever calls it.
        // Fetching a caller-supplied URL is an HTTP helper's whole purpose.
        assert!(requires_external_origin(Some("CWE-918")));
        assert!(requires_external_origin(Some("CWE-22")));
        assert!(!requires_external_origin(Some("CWE-95")));
        assert!(!requires_external_origin(Some("CWE-78")));
        assert!(!requires_external_origin(None));
    }

    #[test]
    fn an_external_source_beats_a_parameter_when_combined() {
        let source = "function f(req, prefix) { return fetch(prefix + req.query.p); }\n";
        assert_eq!(
            taint_for_cwe(source, "javascript", "fetch(", Some("CWE-918")),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_framework_request_read_is_external() {
        // Named methods rather than receiver names: `r` in Go and `ctx` in
        // several frameworks are far too common to treat as request objects.
        let go = "package main\nfunc p(r *http.Request) { t := r.FormValue(\"t\"); http.Get(t) }\n";
        assert_eq!(
            taint_for_cwe(go, "go", "http.Get(", Some("CWE-918")),
            Taint::Tainted {
                origin: Origin::External
            }
        );

        let java = "class D { void f(HttpServletRequest request) { new File(\"/d/\" + request.getParameter(\"n\")); } }";
        assert_eq!(
            taint_for_cwe(java, "java", "new File", Some("CWE-22")),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_call_rooted_at_a_request_object_is_external() {
        // `request.args.get(...)` is a call, so the member branch never sees
        // it; the root of the callee chain is what carries the meaning.
        let source = "from flask import request\ndef f():\n    return requests.get(request.args.get(\"t\"))\n";
        assert_eq!(
            taint_for_cwe(source, "python", "requests.get(", Some("CWE-918")),
            Taint::Tainted {
                origin: Origin::External
            }
        );
    }

    #[test]
    fn a_go_binding_resolves_through_its_expression_list() {
        // Go wraps both sides of `a := b` in an expression_list, so every Go
        // binding resolved to Unknown until that wrapper was looked through.
        let source = "package main\nfunc f() { x := \"literal\"; eval(x) }\n";
        assert_eq!(
            taint_for_cwe(source, "go", "eval(", Some("CWE-95")),
            Taint::Constant
        );
    }

    // ------------------------------------------- what the finding refers to

    #[test]
    fn a_call_with_no_arguments_is_unknown_not_constant() {
        // Nothing was passed, so nothing was proven safe. Treating "no
        // arguments" as "constant arguments" silently suppressed every
        // `new Random()` and `DocumentBuilderFactory.newInstance()` — the
        // weaknesses that are *about* the call rather than its inputs.
        assert_eq!(
            taint_of("const r = new Random();\n", "javascript", "new Random("),
            Taint::Unknown
        );
        assert_eq!(
            taint_of(
                "var f = DocumentBuilderFactory.newInstance();\n",
                "java",
                "newInstance("
            ),
            Taint::Unknown
        );
    }

    #[test]
    fn a_finding_nested_in_an_argument_is_not_judged_by_that_call() {
        // The assignment is not the call. Reading `useEffect`'s arguments to
        // classify `innerHTML` suppressed real XSS findings for a reason that
        // had nothing to do with them.
        let source = "useEffect(() => { node.innerHTML = untrusted; }, []);\n";
        assert_eq!(taint_of(source, "javascript", "innerHTML"), Taint::Unknown);
    }

    #[test]
    fn a_finding_that_names_the_call_is_still_judged_by_its_arguments() {
        // The counterpart: the guard above must not blind the analysis to the
        // ordinary case, including a constant reached through a chain.
        assert_eq!(
            taint_of("wrapper(eval(\"2 + 2\"));\n", "javascript", "eval("),
            Taint::Constant
        );
        assert_eq!(
            taint_of(
                "Runtime.getRuntime().exec(\"ls -la\");\n",
                "java",
                "Runtime.getRuntime().exec"
            ),
            Taint::Constant
        );
    }

    #[test]
    fn a_constructor_argument_is_still_reached_through_the_guard() {
        // `new File(..)` spells its callee with a type rather than a
        // `function` field; classifying it by exclusion keeps it working.
        let source = "class D { File r(HttpServletRequest q) { return new File(\"/var/\" + q.getParameter(\"n\")); } }\n";
        assert!(matches!(
            taint_for_cwe(source, "java", "new File(", Some("CWE-22")),
            Taint::Tainted {
                origin: Origin::External
            }
        ));
    }
}

#[cfg(test)]
mod php_taint_tests {
    use super::*;
    use crate::scanners::syntax;

    fn taint_of(source: &str, language: &str, needle: &str) -> Taint {
        let offset = source.find(needle).expect("needle present in fixture");
        syntax::parse(source, language).taint_at(source, offset, None, Scope::default())
    }

    #[test]
    fn php_superglobals_are_external_input() {
        // Without these, every PHP request value read as merely Unknown, so
        // the attacker-control gate had nothing to say about the one language
        // where the source of untrusted data is spelled unambiguously.
        assert!(matches!(
            taint_of("<?php\neval($_GET['x']);\n", "php", "eval("),
            Taint::Tainted {
                origin: Origin::External
            }
        ));
        assert!(matches!(
            taint_of("<?php\nunserialize($_POST['s']);\n", "php", "unserialize("),
            Taint::Tainted {
                origin: Origin::External
            }
        ));
    }

    #[test]
    fn a_closure_is_the_function_its_parameters_belong_to() {
        // `function ($cmd) { ... }` and `fn($cmd) => ...` are functions of
        // their own. Unrecognised, a sink inside one had no enclosing
        // function, so its parameter was neither a parameter nor anything else.
        for source in [
            "<?php\n$b = function ($cmd) { system($cmd); };\n",
            "<?php\n$b = fn($cmd) => system($cmd);\n",
        ] {
            assert_eq!(
                taint_of(source, "php", "system("),
                Taint::Tainted {
                    origin: Origin::Parameter
                },
                "{source}"
            );
        }
    }

    #[test]
    fn a_php_literal_is_still_constant() {
        assert_eq!(
            taint_of("<?php\neval(\"2 + 2\");\n", "php", "eval("),
            Taint::Constant
        );
    }
}
