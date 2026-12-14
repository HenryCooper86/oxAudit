//! Syntax-aware suppression for the pattern scanners.
//!
//! A regex over raw file text cannot tell the difference between code and a
//! sentence about code. Measured against the committed corpus, that was the
//! single largest source of false positives: `js-eval` fired on
//! `// Never call eval(userInput) here` and on
//! `const WARNING = "Do not use eval(...)"`, both of which are a developer
//! *warning others off* the exact thing being reported.
//!
//! This module parses the file and reports the byte ranges covered by comments
//! and string literals, so a match landing inside one can be dropped.
//!
//! Two properties are deliberate:
//!
//! * **Unsupported languages are not suppressed.** When there is no grammar, no
//!   spans are returned and every match stands. Guessing at comment syntax
//!   would risk suppressing a real finding, and a false negative in a security
//!   scanner is worse than a false positive.
//! * **Strings are suppressed for code rules only.** Secret rules exist to find
//!   credentials, and a credential in source is almost always *inside* a string
//!   literal. Suppressing strings there would delete the entire point.

use std::ops::Range;

use tree_sitter::{Node, Parser};

/// What a match was found inside, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Ordinary code.
    Code,
    /// A line or block comment.
    Comment,
    /// A string, template, or character literal.
    StringLiteral,
}

/// One parse of one file: the comment and string spans, plus the tree the
/// dataflow analysis queries.
///
/// The tree is retained rather than dropped because parsing is roughly forty
/// times the cost of rule matching, and a second parse for taint would double
/// the most expensive part of a scan.
pub struct FileSyntax {
    spans: SyntaxSpans,
    tree: Option<tree_sitter::Tree>,
}

impl FileSyntax {
    /// Byte range of the function enclosing `offset`, if parsed.
    pub fn enclosing_function_range(&self, offset: usize) -> Option<(usize, usize)> {
        let root = self.tree.as_ref()?.root_node();
        let func = super::dataflow::enclosing_function(root, offset)?;
        Some((func.start_byte(), func.end_byte()))
    }

    pub fn spans(&self) -> &SyntaxSpans {
        &self.spans
    }

    /// A regex can extend beyond a call into error handling or another
    /// argument. Only construction inside the statement argument is a SQL sink.
    pub fn match_stays_in_argument(
        &self,
        offset: usize,
        match_end: usize,
        index: usize,
    ) -> Option<bool> {
        use super::dataflow;
        let tree = self.tree.as_ref()?;
        let root = tree.root_node();
        let node = root.descendant_for_byte_range(offset, offset)?;
        if node.parent().is_some_and(|parent| {
            matches!(parent.kind(), "function_item" | "function_signature_item")
                && parent
                    .child_by_field_name("name")
                    .is_some_and(|name| name.byte_range().contains(&offset))
        }) {
            return Some(false);
        }
        let call = dataflow::innermost_call(root, offset)?;
        if !dataflow::names_the_call(call, offset) {
            return None;
        }
        let argument = *dataflow::own_arguments(call).get(index)?;
        Some(match_end <= argument.end_byte())
    }

    /// Ternary branches and Rust alternative patterns can contain pairs of
    /// labels. They do not assign the second label as the first one's secret.
    /// Credentials inside a single branch must still be reported.
    pub fn crosses_label_branches(&self, start: usize, value_offset: usize) -> bool {
        // Identifier-based fallbacks such as password ? password : "..."
        // still contain a hardcoded credential. Only quoted labels qualify.
        if self.spans.context_at(start) != Context::StringLiteral {
            return false;
        }
        let Some(tree) = self.tree.as_ref() else {
            return false;
        };
        let Some(mut node) = tree
            .root_node()
            .descendant_for_byte_range(value_offset, value_offset)
        else {
            return false;
        };
        loop {
            if node.kind() == "or_pattern" {
                let mut key_branch = None;
                let mut value_branch = None;
                let mut cursor = node.walk();
                for (index, branch) in node.named_children(&mut cursor).enumerate() {
                    if branch.byte_range().contains(&start) {
                        key_branch = Some(index);
                    }
                    if branch.byte_range().contains(&value_offset) {
                        value_branch = Some(index);
                    }
                }
                if key_branch.is_some() && value_branch.is_some() && key_branch != value_branch {
                    return true;
                }
            }
            if matches!(node.kind(), "ternary_expression" | "conditional_expression") {
                let branches = ["condition", "consequence", "alternative"];
                let key_branch = branches.iter().position(|field| {
                    node.child_by_field_name(field).is_some_and(|branch| {
                        branch.byte_range().contains(&start)
                            || branch.byte_range().contains(&start.saturating_add(1))
                    })
                });
                let value_branch = branches.iter().position(|field| {
                    node.child_by_field_name(field)
                        .is_some_and(|branch| branch.byte_range().contains(&value_offset))
                });
                if key_branch.is_some() && value_branch.is_some() && key_branch != value_branch {
                    return true;
                }
            }
            let Some(parent) = node.parent() else {
                return false;
            };
            node = parent;
        }
    }

    /// Classify one argument of the call at `offset`, by position.
    ///
    /// For a sink where only one argument is the injection vector, reading the
    /// others answers a question nobody asked — and answers it wrongly, since
    /// a bound parameter beside a parameterised query is attacker-controlled
    /// exactly as it should be.
    pub fn taint_of_argument(
        &self,
        content: &str,
        offset: usize,
        sink_cwe: Option<&str>,
        index: usize,
        scope: super::dataflow::Scope<'_>,
    ) -> super::dataflow::Taint {
        use super::dataflow::{self, Taint};
        let Some(tree) = &self.tree else {
            return Taint::Unknown;
        };
        let root = tree.root_node();
        // The call the finding names, not the outermost call of its chain:
        // `template.queryForObject(sql, Long.class).toString()` has `sql` as
        // argument 0 of `queryForObject` and nothing at all as argument 0 of
        // the chain.
        let Some(call) = dataflow::innermost_call(root, offset) else {
            return Taint::Unknown;
        };
        if !dataflow::names_the_call(call, offset) {
            return Taint::Unknown;
        }
        let arguments = dataflow::own_arguments(call);
        // A call that was not given this argument tells us nothing about it.
        let Some(argument) = arguments.get(index) else {
            return Taint::Unknown;
        };
        // A script's top level is read like a function body.
        let function = dataflow::enclosing_function(root, offset)
            .or_else(|| dataflow::is_dynamic(root).then_some(root));
        dataflow::classify_expression(*argument, content, function, sink_cwe, scope)
    }

    /// Collapse hits of one rule that describe a single nested expression.
    ///
    /// `new FileInputStream(new File(path))` is one defect written with two
    /// constructors. A rule matching the sink alone matches both, and the
    /// reviewer clears the same statement twice — 97 of the 268 path traversal
    /// cases in the OWASP Benchmark are written this way.
    ///
    /// The *outer* hit is the one kept: it is the call that actually reaches
    /// the filesystem, and it is the only one that sees every operand.
    /// `new File(new File(ROOT), name)` puts the constant on the inner
    /// constructor and the attacker's string on the outer one, so keeping the
    /// inner hit reports the half that is safe and drops the half that is not.
    ///
    /// Only hits of the same rule collapse. Two different weaknesses on one
    /// line are two findings, however they nest.
    pub fn drop_nested_duplicates(&self, hits: &mut Vec<super::patterns::PatternHit>) {
        use super::dataflow;
        if hits.len() < 2 {
            return;
        }
        let Some(tree) = &self.tree else {
            return;
        };
        let root = tree.root_node();
        let calls: Vec<Option<std::ops::Range<usize>>> = hits
            .iter()
            .map(|hit| dataflow::enclosing_call(root, hit.offset).map(|call| call.byte_range()))
            .collect();
        let mut keep = vec![true; hits.len()];
        for (outer, outer_call) in calls.iter().enumerate() {
            let Some(outer_call) = outer_call else {
                continue;
            };
            for (inner, inner_call) in calls.iter().enumerate() {
                if inner == outer || hits[inner].rule_index != hits[outer].rule_index {
                    continue;
                }
                let Some(inner_call) = inner_call else {
                    continue;
                };
                let contained = outer_call.start <= inner_call.start
                    && inner_call.end <= outer_call.end
                    && inner_call != outer_call;
                if contained {
                    keep[inner] = false;
                }
            }
        }
        let mut alive = keep.iter();
        hits.retain(|_| *alive.next().unwrap_or(&true));
    }

    /// The literal value one argument of the call at `offset` resolves to.
    ///
    /// `None` whenever it cannot be named — no grammar, no call, no such
    /// argument, or a value the resolver will not guess at. Callers treat that
    /// as "do not claim to know".
    pub fn resolved_argument(
        &self,
        content: &str,
        offset: usize,
        index: usize,
        config: &super::config_values::ProjectConfig,
    ) -> Option<String> {
        use super::dataflow;
        let tree = self.tree.as_ref()?;
        let root = tree.root_node();
        let call = dataflow::innermost_call(root, offset)?;
        if !dataflow::names_the_call(call, offset) {
            return None;
        }
        let argument = *dataflow::own_arguments(call).get(index)?;
        // A script's top level is read like a function body.
        let function = dataflow::enclosing_function(root, offset)
            .or_else(|| dataflow::is_dynamic(root).then_some(root));
        dataflow::resolve_string_value(argument, content, function, config)
    }

    /// How many arguments the call at `offset` was given, when the finding
    /// names a call at all.
    ///
    /// `None` when there is no grammar, no enclosing call, or the finding sits
    /// inside a call rather than naming one — every case where the count would
    /// be answering a question nobody asked.
    pub fn argument_count_at(&self, offset: usize) -> Option<usize> {
        use super::dataflow;
        let tree = self.tree.as_ref()?;
        let call = dataflow::enclosing_call(tree.root_node(), offset)?;
        if !dataflow::names_the_call(call, offset) {
            return None;
        }
        Some(dataflow::chain_arguments(call).len())
    }

    /// Is the call named at `offset` a `<receiver>.<method>(…)` for one of
    /// `methods`, whose result is only an operand of an equality comparison?
    ///
    /// A path that is compared is never opened. Node's test for "am I the
    /// main module", `path.resolve(process.argv[1]) === fileURLToPath(…)`,
    /// builds a path from argv and touches no file. Parentheses around the
    /// call are looked through; anything else around it (an argument, an
    /// assignment, a further member access) answers false, so the finding
    /// stays.
    pub fn call_is_only_compared_at(&self, content: &str, offset: usize, methods: &[&str]) -> bool {
        use super::dataflow;
        let Some(tree) = self.tree.as_ref() else {
            return false;
        };
        let Some(call) = dataflow::enclosing_call(tree.root_node(), offset) else {
            return false;
        };
        if call.kind() != "call_expression" || !dataflow::names_the_call(call, offset) {
            return false;
        }
        let named = call
            .child_by_field_name("function")
            .filter(|callee| callee.kind() == "member_expression")
            .and_then(|callee| callee.child_by_field_name("property"))
            .and_then(|property| content.get(property.byte_range()))
            .is_some_and(|name| methods.contains(&name));
        if !named {
            return false;
        }
        let mut node = call;
        while let Some(parent) = node.parent() {
            if parent.kind() == "parenthesized_expression" {
                node = parent;
                continue;
            }
            return parent.kind() == "binary_expression"
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| {
                        matches!(operator.kind(), "===" | "!==" | "==" | "!=")
                    });
        }
        false
    }

    /// Byte ranges of this file that exist only for tests.
    ///
    /// Path classification is right about which files are tests and says
    /// nothing about position — which is the whole problem for a Rust
    /// `#[cfg(test)]` module sitting at the bottom of a production file.
    pub fn test_regions(&self, content: &str, language: &str) -> Vec<std::ops::Range<usize>> {
        let Some(tree) = &self.tree else {
            return Vec::new();
        };
        super::testscope::test_regions(tree.root_node(), content, language)
    }

    /// Does the function around `offset`, or the file when the match is in no
    /// function, switch on external entities as code?
    pub fn enables_external_entities(&self, content: &str, offset: usize) -> bool {
        static ENABLES: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(r"feature_external_ges\s*,\s*(?:True|1)\b")
                .expect("the entity feature pattern compiles")
        });
        let (start, end) = self
            .enclosing_function_range(offset)
            .unwrap_or((0, content.len()));
        ENABLES
            .find_iter(&content[start..end])
            .any(|found| self.spans.context_at(start + found.start()) == Context::Code)
    }

    /// Whether a gated rule's condition holds at `offset`, and what it proved.
    /// The outer `None` means there is no syntax tree to ask.
    pub fn gate_at(
        &self,
        content: &str,
        offset: usize,
        gate: super::sink_gates::Gate,
        cwe: Option<&str>,
    ) -> Option<Option<super::dataflow::Taint>> {
        let tree = self.tree.as_ref()?;
        Some(super::sink_gates::holds(
            gate,
            tree.root_node(),
            content,
            offset,
            cwe,
        ))
    }

    /// Can an attacker choose the value reaching the sink at `offset`?
    ///
    /// `sink_cwe` is the weakness class the matched rule describes. It is what
    /// makes sanitizer recognition safe: a transform only excuses a sink whose
    /// weakness it actually neutralizes, so `escapeHtml` never excuses `eval`.
    ///
    /// `Unknown` whenever there is no grammar, no enclosing call, or the value
    /// cannot be traced — every one of those keeps the finding.
    pub fn taint_at(
        &self,
        content: &str,
        offset: usize,
        sink_cwe: Option<&str>,
        scope: super::dataflow::Scope<'_>,
    ) -> super::dataflow::Taint {
        use super::dataflow::{self, Taint};
        let Some(tree) = &self.tree else {
            return Taint::Unknown;
        };
        let root = tree.root_node();
        let Some(call) = dataflow::enclosing_call(root, offset) else {
            return Taint::Unknown;
        };
        // Argument taint only means something when the finding *is* the call.
        if !dataflow::names_the_call(call, offset) {
            return Taint::Unknown;
        }
        let arguments = dataflow::chain_arguments(call);
        if arguments.is_empty() {
            // Nothing to reason about. Previously this returned Constant on
            // the grounds that a call taking nothing cannot be fed anything —
            // true for eval-style sinks, and wrong for the rules where the
            // call itself is the defect. `DocumentBuilderFactory.newInstance()`
            // and `new Random()` take no arguments and are exactly the finding,
            // and both were being suppressed.
            return Taint::Unknown;
        }
        // A script's top level is read like a function body.
        let function = dataflow::enclosing_function(root, offset)
            .or_else(|| dataflow::is_dynamic(root).then_some(root));
        // One tainted argument taints the call: a fluent chain is a single
        // expression as far as an attacker is concerned.
        dataflow::combine_all(arguments.into_iter().map(|argument| {
            dataflow::classify_expression(argument, content, function, sink_cwe, scope)
        }))
    }
}

/// Byte ranges of comments and string literals in one file.
#[derive(Debug, Default, Clone)]
pub struct SyntaxSpans {
    comments: Vec<Range<usize>>,
    strings: Vec<Range<usize>>,
    /// The interpolations inside string literals: code that the enclosing
    /// string's range must not swallow.
    interpolations: Vec<Range<usize>>,
    /// False when no grammar covered this file, so nothing may be suppressed.
    analyzed: bool,
}

impl SyntaxSpans {
    /// Mask ASCII inside known comments/literals for the Rust SQL rule's
    /// ASCII construction markers, including in macro token trees. Preserve
    /// non-ASCII bytes so both byte offsets and bounded regex character counts
    /// stay unchanged. This is not a general-purpose code-only representation.
    pub(super) fn mask_non_code_ascii(&self, content: &str) -> String {
        let mut bytes = content.as_bytes().to_vec();
        for span in self.comments.iter().chain(&self.strings) {
            for byte in &mut bytes[span.clone()] {
                if byte.is_ascii() {
                    *byte = b' ';
                }
            }
        }
        String::from_utf8(bytes).expect("replacing only ASCII preserves UTF-8")
    }

    /// Whether a grammar was available and the file parsed.
    pub fn analyzed(&self) -> bool {
        self.analyzed
    }

    /// Classify a byte offset within the file.
    pub fn context_at(&self, offset: usize) -> Context {
        if !self.analyzed {
            return Context::Code;
        }
        if self.comments.iter().any(|span| span.contains(&offset)) {
            return Context::Comment;
        }
        // The innermost enclosing span decides: an interpolation is code even
        // though it lies inside its string's range, and a string inside an
        // interpolation is a string again.
        let innermost = |spans: &[Range<usize>]| {
            spans
                .iter()
                .filter(|span| span.contains(&offset))
                .map(|span| span.start)
                .max()
        };
        let string = innermost(&self.strings);
        match innermost(&self.interpolations) {
            Some(interpolation) if Some(interpolation) > string => Context::Code,
            _ if string.is_some() => Context::StringLiteral,
            _ => Context::Code,
        }
    }

    /// Should a source-pattern match at this offset be reported?
    ///
    /// Comments and string literals both describe code rather than being it.
    pub fn allows_code_match(&self, offset: usize) -> bool {
        matches!(self.context_at(offset), Context::Code)
    }

    /// Should a secret match at this offset be reported?
    ///
    /// Comments are suppressed — a credential named in a comment is usually
    /// prose about credentials. Strings are not, because a hardcoded secret is
    /// a string literal by definition.
    pub fn allows_secret_match(&self, offset: usize) -> bool {
        !matches!(self.context_at(offset), Context::Comment)
    }

    /// Does hardening at this offset count as actually applied?
    ///
    /// Comments are suppressed — `// TODO: switch to defusedxml` is a plan,
    /// not a mitigation. String literals are *not*, because a string literal
    /// is how most hardening is spelled:
    /// `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`
    /// puts the only evidence of the fix inside a quoted feature URI. Reusing
    /// the stricter code-only test here made the guard unfirable for the
    /// commonest form of the fix it exists to recognise.
    pub fn allows_hardening_match(&self, offset: usize) -> bool {
        !matches!(self.context_at(offset), Context::Comment)
    }
}

/// The grammar for a language, if this build carries one.
///
/// Returning `None` is a normal outcome, not a failure: it means matches in
/// this file are reported without syntax filtering. That is also what a build
/// compiled without a grammar's feature does, so a stripped binary loses
/// precision and never recall — see [`compiled_grammars`] for what is present.
fn language_for(language: &str) -> Option<tree_sitter::Language> {
    match language {
        #[cfg(feature = "grammar-javascript")]
        "javascript" => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "grammar-typescript")]
        "typescript" => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        #[cfg(all(not(feature = "grammar-typescript"), feature = "grammar-javascript"))]
        "typescript" => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "grammar-typescript")]
        "tsx" => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        #[cfg(all(not(feature = "grammar-typescript"), feature = "grammar-javascript"))]
        "tsx" => Some(tree_sitter_javascript::LANGUAGE.into()),
        #[cfg(feature = "grammar-python")]
        "python" => Some(tree_sitter_python::LANGUAGE.into()),
        #[cfg(feature = "grammar-java")]
        "java" => Some(tree_sitter_java::LANGUAGE.into()),
        #[cfg(feature = "grammar-rust")]
        "rust" => Some(tree_sitter_rust::LANGUAGE.into()),
        #[cfg(feature = "grammar-go")]
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        // PHP's crate ships two grammars: the full one expects `<?php` tags,
        // which is what a scanned `.php` file actually contains.
        #[cfg(feature = "grammar-php")]
        "php" => Some(tree_sitter_php::LANGUAGE_PHP.into()),
        #[cfg(feature = "grammar-ruby")]
        "ruby" => Some(tree_sitter_ruby::LANGUAGE.into()),
        #[cfg(feature = "grammar-c")]
        "c" => Some(tree_sitter_c::LANGUAGE.into()),
        #[cfg(feature = "grammar-cpp")]
        "cpp" => Some(tree_sitter_cpp::LANGUAGE.into()),
        #[cfg(feature = "grammar-csharp")]
        "csharp" => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        #[cfg(feature = "grammar-kotlin")]
        "kotlin" => Some(tree_sitter_kotlin_ng::LANGUAGE.into()),
        #[cfg(feature = "grammar-swift")]
        "swift" => Some(tree_sitter_swift::LANGUAGE.into()),
        _ => None,
    }
}

/// Every language this build can parse, in a stable order.
///
/// Reported rather than assumed: a binary built without a grammar scans that
/// language on text alone, and a benchmark run against it will score
/// differently for a reason that is not the scanner. The corpus builder
/// already learned that lesson the expensive way — twelve fixtures scored as
/// misses because an extension map was missing three entries, and the report
/// blamed recall.
pub fn compiled_grammars() -> &'static [&'static str] {
    &[
        #[cfg(feature = "grammar-javascript")]
        "javascript",
        #[cfg(feature = "grammar-javascript")]
        "typescript",
        #[cfg(feature = "grammar-python")]
        "python",
        #[cfg(feature = "grammar-java")]
        "java",
        #[cfg(feature = "grammar-rust")]
        "rust",
        #[cfg(feature = "grammar-go")]
        "go",
        #[cfg(feature = "grammar-php")]
        "php",
        #[cfg(feature = "grammar-ruby")]
        "ruby",
        #[cfg(feature = "grammar-c")]
        "c",
        #[cfg(feature = "grammar-cpp")]
        "cpp",
        #[cfg(feature = "grammar-csharp")]
        "csharp",
        #[cfg(feature = "grammar-kotlin")]
        "kotlin",
        #[cfg(feature = "grammar-swift")]
        "swift",
    ]
}

/// The Cargo feature that compiles this language's grammar, if the language is
/// one oxAudit can ever parse.
///
/// `None` for languages that are text-only in every build (SQL, shell, YAML,
/// ...). Those are not a coverage gap: their rules were written to fire on raw
/// text. The distinction matters because "no grammar for this language" must
/// warn only when a full build would have had one.
pub fn grammar_feature(language: &str) -> Option<&'static str> {
    match language {
        "javascript" | "typescript" => Some("grammar-javascript"),
        "python" => Some("grammar-python"),
        "java" => Some("grammar-java"),
        "rust" => Some("grammar-rust"),
        "go" => Some("grammar-go"),
        "php" => Some("grammar-php"),
        "ruby" => Some("grammar-ruby"),
        "c" => Some("grammar-c"),
        "cpp" => Some("grammar-cpp"),
        "csharp" => Some("grammar-csharp"),
        "kotlin" => Some("grammar-kotlin"),
        "swift" => Some("grammar-swift"),
        _ => None,
    }
}

/// Languages that get syntax filtering, for reporting a rule's confidence.
pub fn is_supported(language: &str) -> bool {
    language_for(language).is_some()
}

/// Node kinds that are comments across the supported grammars.
fn is_comment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            // Rust doc comments carry the remediation advice that most often
            // names the very construct a rule looks for.
            | "doc_comment"
            | "outer_doc_comment_marker"
            | "inner_doc_comment_marker"
            // Swift names its block comment separately.
            | "multiline_comment"
    )
}

/// Node kinds that are string-like across the supported grammars.
///
/// Interpolated templates are included, so their literal parts are text. The
/// interpolations themselves are carved back out as code by [`collect`]:
/// `` `${eval(x)}` `` is the same call as `eval(x)` written anywhere else.
fn is_string_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "string_fragment"
            | "template_string"
            | "raw_string_literal"
            | "character_literal"
            | "concatenated_string"
            // Rust
            | "string_content"
            // Go
            | "interpreted_string_literal"
            | "raw_string_literal_content"
            | "interpreted_string_literal_content"
            // PHP: `encapsed_string` is the double-quoted form, which is the
            // one that carries prose. Heredocs are marked whole so the body
            // and its delimiters go together. A nowdoc cannot interpolate, so
            // its body is one literal.
            | "encapsed_string"
            | "heredoc"
            | "heredoc_body"
            | "nowdoc_body"
            // Ruby: `%w[..]` word arrays, and a heredoc whose body the grammar
            // hangs beside the assignment rather than inside it.
            | "bare_string"
            | "string_array"
            | "heredoc_content"
            // C and C++ spell a character literal differently from Rust and
            // Java, and C++ raw strings carry their content in a child.
            | "char_literal"
            | "raw_string_content"
            // C#: verbatim (@"..") and interpolated ($"..") strings are
            // distinct node kinds from the plain literal.
            | "string_literal_content"
            | "verbatim_string_literal"
            | "interpolated_string_expression"
            | "character_literal_content"
            // Kotlin and Swift triple-quoted strings.
            | "multiline_string_literal"
            | "multi_line_str_text"
            // Swift's ordinary "..." literal and its text.
            | "line_string_literal"
            | "line_str_text"
    )
}

/// Node kinds that hold a string's interpolation: the expression between the
/// braces, wrapped in its delimiters.
fn is_interpolation_kind(kind: &str) -> bool {
    matches!(
        kind,
        // JavaScript and TypeScript: `${…}`.
        "template_substitution"
            // Python, Ruby, C#, Kotlin.
            | "interpolation"
            // Swift.
            | "interpolated_expression"
            // Java.
            | "string_interpolation"
    )
}

/// Parse `content` and collect comment and string spans.
///
/// A file that fails to parse yields un-analyzed spans rather than an error:
/// oxAudit scans whatever it is pointed at, including files mid-edit and files
/// in dialects the grammar does not accept, and refusing to scan those would
/// trade a false positive for a blind spot.
pub fn analyze(content: &str, language: &str) -> SyntaxSpans {
    parse(content, language).spans
}

/// Parse once using the best grammar for `(path, language)` — distinguishing
/// `.ts`/`.mts`/`.cts` (`LANGUAGE_TYPESCRIPT`) and `.tsx` (`LANGUAGE_TSX`)
/// from plain JavaScript so TypeScript type syntax does not produce error ASTs.
pub fn parse_for_path(path: &str, content: &str, language: &str) -> FileSyntax {
    let lower = path.to_ascii_lowercase();
    let effective = if language == "javascript" {
        if lower.ends_with(".tsx") {
            "tsx"
        } else if lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
            "typescript"
        } else {
            language
        }
    } else {
        language
    };
    parse(content, effective)
}

/// Parse once and keep the tree for both span queries and taint queries.
pub fn parse(content: &str, language: &str) -> FileSyntax {
    let unparsed = FileSyntax {
        spans: SyntaxSpans::default(),
        tree: None,
    };
    let Some(grammar) = language_for(language) else {
        return unparsed;
    };
    let mut parser = Parser::new();
    if parser.set_language(&grammar).is_err() {
        return unparsed;
    }
    let Some(tree) = parser.parse(content, None) else {
        return unparsed;
    };

    let mut spans = SyntaxSpans {
        analyzed: true,
        ..Default::default()
    };
    collect(tree.root_node(), &mut spans);
    FileSyntax {
        spans,
        tree: Some(tree),
    }
}

/// Walk the tree, recording comment and string ranges.
///
/// Iterative rather than recursive: a deeply nested file from a scan target
/// must not be able to exhaust the stack, which is the same property the
/// pom.xml parser is held to.
fn collect(root: Node<'_>, spans: &mut SyntaxSpans) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if is_comment_kind(kind) {
            spans.comments.push(node.byte_range());
            // Nothing inside a comment needs finer classification.
            continue;
        }
        if is_string_kind(kind) {
            spans.strings.push(node.byte_range());
        }
        if is_interpolation_kind(kind) {
            spans.interpolations.push(node.byte_range());
        } else if matches!(kind, "encapsed_string" | "heredoc_body") {
            // PHP hangs the expressions of a double-quoted or heredoc string
            // directly on the string, with no interpolation node of their own.
            let mut cursor = node.walk();
            for child in node
                .children(&mut cursor)
                .filter(|child| child.is_named() && !is_string_kind(child.kind()))
            {
                spans.interpolations.push(child.byte_range());
            }
        }
        // Keep descending: what a string contains is classified again, and a
        // nested string is still a string.
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Byte offset of `needle` in `haystack`, for pointing at a specific match.
    fn offset_of(haystack: &str, needle: &str) -> usize {
        haystack.find(needle).expect("needle present in fixture")
    }

    #[test]
    fn an_unsupported_language_suppresses_nothing() {
        // The safe direction: no grammar means every match stands. Guessing at
        // comment syntax could hide a real finding.
        let spans = analyze("# eval( in something we cannot parse", "brainfuck");
        assert!(!spans.analyzed());
        assert!(spans.allows_code_match(0));
        assert_eq!(spans.context_at(0), Context::Code);
    }

    #[test]
    fn javascript_line_comments_are_recognised() {
        let source = "// never call eval(x) here\nrun();\n";
        let spans = analyze(source, "javascript");
        assert!(spans.analyzed());
        assert_eq!(
            spans.context_at(offset_of(source, "eval(x)")),
            Context::Comment
        );
        assert!(!spans.allows_code_match(offset_of(source, "eval(x)")));
    }

    #[test]
    fn javascript_block_comments_are_recognised() {
        let source = "/*\n * eval(x) was removed\n */\nrun();\n";
        let spans = analyze(source, "javascript");
        assert_eq!(
            spans.context_at(offset_of(source, "eval(x)")),
            Context::Comment
        );
    }

    #[test]
    fn javascript_string_literals_are_recognised() {
        let source = "const WARNING = \"do not use eval(...) on input\";\n";
        let spans = analyze(source, "javascript");
        assert_eq!(
            spans.context_at(offset_of(source, "eval(...)")),
            Context::StringLiteral
        );
        assert!(!spans.allows_code_match(offset_of(source, "eval(...)")));
    }

    #[test]
    fn real_code_is_left_alone() {
        let source = "function render(input) {\n  return eval(input);\n}\n";
        let spans = analyze(source, "javascript");
        assert_eq!(
            spans.context_at(offset_of(source, "eval(input)")),
            Context::Code
        );
        assert!(spans.allows_code_match(offset_of(source, "eval(input)")));
    }

    #[test]
    fn python_comments_and_docstrings_are_recognised() {
        let source =
            "# eval(x) is forbidden\ndef f():\n    \"\"\"Do not eval(y).\"\"\"\n    return 1\n";
        let spans = analyze(source, "python");
        assert_eq!(
            spans.context_at(offset_of(source, "eval(x)")),
            Context::Comment
        );
        assert_eq!(
            spans.context_at(offset_of(source, "eval(y)")),
            Context::StringLiteral
        );
    }

    #[test]
    fn java_comments_are_recognised() {
        let source =
            "class A {\n  // Runtime.getRuntime().exec(cmd) was removed\n  void f() {}\n}\n";
        let spans = analyze(source, "java");
        assert_eq!(
            spans.context_at(offset_of(source, "Runtime.getRuntime")),
            Context::Comment
        );
    }

    #[test]
    fn secrets_are_still_found_inside_strings() {
        // A hardcoded credential is a string literal by definition. Suppressing
        // strings for secret rules would delete the entire point of them.
        let source = "const key = \"Zx8Z2vQ4mNbR7tYuI1oP3aS5dF6gH9jK\";\n";
        let spans = analyze(source, "javascript");
        let offset = offset_of(source, "Zx8Z");
        assert_eq!(spans.context_at(offset), Context::StringLiteral);
        assert!(spans.allows_secret_match(offset));
        assert!(!spans.allows_code_match(offset));
    }

    #[test]
    fn secrets_named_in_a_comment_are_suppressed() {
        let source = "// password = \"hunter2istheexample\"\nconnect();\n";
        let spans = analyze(source, "javascript");
        assert!(!spans.allows_secret_match(offset_of(source, "hunter2")));
    }

    #[test]
    fn a_file_that_does_not_parse_cleanly_still_yields_usable_spans() {
        // tree-sitter recovers from errors rather than refusing, so a file
        // mid-edit is still analysed. What matters is that it does not panic
        // and does not claim spans it has not seen.
        let source = "function broken( {\n  // eval(x)\n";
        let spans = analyze(source, "javascript");
        assert!(spans.analyzed());
        assert_eq!(
            spans.context_at(offset_of(source, "eval(x)")),
            Context::Comment
        );
    }

    #[test]
    fn deeply_nested_input_does_not_exhaust_the_stack() {
        // The walk is iterative for the same reason the pom.xml parser is:
        // a scan target can be hostile, and nesting depth must cost heap.
        let source = format!("{}1{}", "[".repeat(20_000), "]".repeat(20_000));
        let spans = analyze(&source, "javascript");
        assert!(spans.analyzed());
    }

    #[test]
    fn empty_input_is_handled() {
        let spans = analyze("", "python");
        assert!(spans.analyzed());
        assert_eq!(spans.context_at(0), Context::Code);
    }

    #[test]
    fn the_test_suite_assumes_every_grammar_is_compiled_in() {
        // Most of this suite asserts what a grammar does with a language, and
        // those tests cannot pass without it. Rather than let a reduced build
        // produce dozens of confusing failures, say the one true thing once.
        //
        // `cargo build --no-default-features` is supported and checked in CI;
        // `cargo test` is not, and expects the default feature set.
        assert_eq!(
            compiled_grammars().len(),
            13,
            "the test suite expects every grammar; run `cargo test` without \
             --no-default-features or a reduced --features set"
        );
    }

    #[test]
    fn every_compiled_grammar_actually_parses() {
        // A feature that adds a dependency but no match arm would leave the
        // language listed and unparsed, which is the one inconsistency the
        // listing itself cannot reveal.
        for language in compiled_grammars() {
            assert!(
                is_supported(language),
                "{language} is listed but not parsed"
            );
        }
    }

    #[test]
    fn supported_languages_are_reported_accurately() {
        assert!(is_supported("javascript"));
        assert!(is_supported("python"));
        assert!(is_supported("java"));
        assert!(is_supported("rust"));
        assert!(is_supported("go"));
        assert!(is_supported("php"));
        assert!(is_supported("ruby"));
        assert!(is_supported("c"));
        assert!(is_supported("cpp"));
        // Detected by extension and scanned on text alone: a language oxAudit
        // routes findings for but carries no grammar behind.
        assert!(!is_supported("shell"));
        assert!(!is_supported("sql"));
        assert!(!is_supported(""));
    }

    #[test]
    fn rust_doc_comments_and_strings_are_recognised() {
        // The shape that survived every earlier fix: a detector whose doc
        // comment and pattern constant both name what it searches for.
        let source = concat!(
            "/// Redacts PEM private keys before a finding leaves the process.\n",
            "pub const PEM_HEADER: &str = \"-----BEGIN RSA PRIVATE KEY-----\";\n",
        );
        let spans = analyze(source, "rust");
        assert!(spans.analyzed());
        assert_eq!(
            spans.context_at(offset_of(source, "PEM private keys")),
            Context::Comment
        );
        assert_eq!(
            spans.context_at(offset_of(source, "-----BEGIN RSA")),
            Context::StringLiteral
        );
    }

    #[test]
    fn rust_sql_in_a_string_is_not_a_code_match() {
        let source = "let _ = connection.execute(\"UPDATE runs SET version = \", []);\n";
        let spans = analyze(source, "rust");
        assert!(!spans.allows_code_match(offset_of(source, "UPDATE runs")));
    }

    #[test]
    fn go_comments_and_strings_are_recognised() {
        let source = "package main\n// exec.Command(\"sh\") was removed\nvar warn = \"avoid exec.Command\"\n";
        let spans = analyze(source, "go");
        assert!(spans.analyzed());
        assert_eq!(
            spans.context_at(offset_of(source, "exec.Command(")),
            Context::Comment
        );
    }

    #[test]
    fn code_inside_an_interpolation_is_code() {
        // The expression between the braces is the same call written
        // anywhere else; only the literal text around it is a string.
        for (language, source, call) in [
            (
                "javascript",
                "const r = `head ${eval(userInput)} tail`;\n",
                "eval(",
            ),
            (
                "typescript",
                "const r = `head ${eval(userInput)} tail`;\n",
                "eval(",
            ),
            ("python", "x = f\"head {eval(y)} tail\"\n", "eval("),
            ("ruby", "x = \"head #{eval(a)} tail\"\n", "eval("),
            (
                "csharp",
                "var x = $\"head {Process.Start(cmd)} tail\";\n",
                "Process.Start(",
            ),
            (
                "kotlin",
                "val x = \"\"\"head ${exec(a)} tail\"\"\";\n",
                "exec(",
            ),
            ("swift", "let x = \"head \\(eval(b)) tail\";\n", "eval("),
            (
                "java",
                "class A { String s = STR.\"head \\{eval(x)} tail\"; }\n",
                "eval(",
            ),
            (
                "php",
                "<?php\n$x = \"head {$obj->eval($a)} tail\";\n",
                "eval(",
            ),
        ] {
            let spans = analyze(source, language);
            assert!(spans.analyzed(), "{language}");
            let call = source.find(call).expect("call in fixture");
            let literal = source.find("tail").expect("literal in fixture");
            assert_eq!(
                spans.context_at(call),
                Context::Code,
                "{language}: {source:?}"
            );
            assert_eq!(
                spans.context_at(literal),
                Context::StringLiteral,
                "{language}: {source:?}"
            );
        }

        // A string inside an interpolation is a string again.
        let source = "const r = `${foo(\"bar eval(x)\")}`;\n";
        let spans = analyze(source, "javascript");
        assert_eq!(
            spans.context_at(source.find("eval(x)").expect("nested call")),
            Context::StringLiteral
        );
    }

    #[test]
    fn a_php_nowdoc_is_one_literal() {
        let source = "<?php\n$x = <<<'EOT'\neval(x);\nEOT;\n";
        let spans = analyze(source, "php");
        assert_eq!(
            spans.context_at(source.find("eval(x)").expect("body")),
            Context::StringLiteral
        );
    }
}
