//! Bounded proofs for immutable Java local values at one use site.
//!
//! The general resolver combines earlier definitions. This narrower pass can
//! prove that a later assignment replaced them, or that a constant condition
//! excludes them. It interprets one method body in order and models:
//!
//! * int, boolean, char and String locals, with known values where a literal
//!   fixes them (`"ABC".charAt(1)` is `'B'`);
//! * `if`, the classic `switch` on a known selector (with fallthrough and
//!   `break`), and branches that always `return` or `throw`, which add nothing
//!   to the state after them;
//! * local `ArrayList`/`HashMap` values created empty in the method and only
//!   touched through `add`, `remove(int)`, `put`, `get` and `size` with literal
//!   indexes and keys. Any other use of the collection (passing it anywhere,
//!   aliasing it, iterating it) forgets its contents;
//! * calls to a method declared once in the same file that cannot be
//!   overridden (`private` or `static`, or called on `new Inner()` of a class
//!   declared here), evaluated with the caller's argument values;
//! * `SCREAMING_CASE` field reads, as constants by the convention the general
//!   classifier already applies.
//!
//! Loops, other calls, fields, exception handlers and exhausted budgets never
//! prove a value safe: they leave the locals they may write unknown. Only a
//! positive proof changes the general classifier's result, and no result from
//! this pass is used to claim sanitization.

use std::collections::BTreeMap;
use tree_sitter::Node;

const MAX_STEPS: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_LOCALS: usize = 128;
/// Same-file method summaries followed below the method being proven.
const MAX_CALL_DEPTH: usize = 2;
/// Elements one local collection may hold before its contents are forgotten.
const MAX_ELEMENTS: usize = 64;
/// Distinct known strings one proof keeps, and the longest it builds.
const MAX_TEXTS: usize = 1024;
const MAX_TEXT_LEN: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Value {
    Int(i32),
    Bool(bool),
    /// A known UTF-16 code unit.
    Char(u16),
    /// A known string, interned in `Proof::texts`: equal ids are equal text.
    Text(usize),
    /// A string nobody chose at run time, content unknown.
    String,
    /// Different known integers/booleans can be safe without a known value.
    Constant,
    Unknown,
}

#[cfg(all(test, feature = "grammar-java"))]
mod tests {
    use super::*;

    fn proves_sql(body: &str) -> bool {
        let source = format!("class Query {{ void run() {{ {body} consume(sql); }} }}");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error(), "budget fixture must parse");
        let offset = source.find("consume(sql)").unwrap() + "consume(".len();
        let function =
            super::super::dataflow::enclosing_function(tree.root_node(), offset).unwrap();
        constant_local(function, &source, "sql", offset)
    }

    #[test]
    fn java_step_budget_exhaustion_declines_even_an_already_constant_local() {
        // Rejecting the parse or failing to resolve sql would make this test
        // vacuous. The same value has a positive proof with a short history.
        assert!(proves_sql(r#"String sql = "SELECT 1"; sql = "SELECT 1";"#));
        let writes = r#"sql = "SELECT 1";"#.repeat(MAX_STEPS + 1);
        let body = format!(r#"String sql = "SELECT 1"; {writes}"#);
        assert!(!proves_sql(&body));
    }

    #[test]
    fn java_local_budget_exhaustion_declines_even_an_already_constant_local() {
        assert!(proves_sql(r#"String sql = "SELECT 1"; int unrelated = 0;"#));
        let declarations = (0..MAX_LOCALS)
            .map(|index| format!("int unrelated{index} = 0;"))
            .collect::<String>();
        let body = format!(r#"String sql = "SELECT 1"; {declarations}"#);
        assert!(!proves_sql(&body));
    }

    #[test]
    fn an_integer_guard_proves_the_selected_local_assignment() {
        let source = r#"class Query {
            void run(String input) {
                int limit = 13;
                String query;
                if ((5 * 9) - limit > 30) query = "SELECT 1";
                else query = input;
                consume(query);
            }
        }"#;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let offset = source.find("consume(query)").unwrap() + "consume(".len();
        let function =
            super::super::dataflow::enclosing_function(tree.root_node(), offset).unwrap();
        assert!(constant_local(function, source, "query", offset));
    }
}

impl Value {
    fn join(self, other: Self) -> Self {
        if self == other {
            self
        } else if self == Self::Unknown || other == Self::Unknown {
            Self::Unknown
        } else if self.is_string() && other.is_string() {
            Self::String
        } else {
            Self::Constant
        }
    }

    fn is_string(self) -> bool {
        matches!(self, Self::Text(_) | Self::String)
    }

    /// A value a `switch` label can be compared with exactly.
    fn is_exact(self) -> bool {
        matches!(self, Self::Int(_) | Self::Char(_) | Self::Text(_))
    }

    /// Java promotes `char` to `int` in arithmetic and comparisons.
    fn numeric(self) -> Option<i32> {
        match self {
            Self::Int(value) => Some(value),
            Self::Char(value) => Some(i32::from(value)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalType {
    Int,
    Bool,
    Char,
    String,
    List,
    Map,
    Unsupported,
}

impl LocalType {
    fn of(declared: &str) -> Self {
        let base = declared.split('<').next().unwrap_or(declared).trim();
        match base {
            "int" => Self::Int,
            "boolean" => Self::Bool,
            "char" => Self::Char,
            "String" | "java.lang.String" => Self::String,
            "List" | "java.util.List" | "ArrayList" | "java.util.ArrayList" => Self::List,
            "Map" | "java.util.Map" | "HashMap" | "java.util.HashMap" => Self::Map,
            _ => Self::Unsupported,
        }
    }
}

/// What a local collection is known to hold.
#[derive(Clone, PartialEq, Eq)]
enum Items {
    List(Vec<Value>),
    /// Keys are interned text ids.
    Map(Vec<(usize, Value)>),
}

impl Items {
    /// Contents after either of two paths: element by element when both paths
    /// built the same shape, otherwise unknown.
    fn join(left: &Option<Self>, right: &Option<Self>) -> Option<Self> {
        match (left.as_ref()?, right.as_ref()?) {
            (Self::List(left), Self::List(right)) if left.len() == right.len() => Some(Self::List(
                left.iter().zip(right).map(|(a, b)| a.join(*b)).collect(),
            )),
            (Self::Map(left), Self::Map(right))
                if left.len() == right.len()
                    && left.iter().zip(right).all(|((a, _), (b, _))| a == b) =>
            {
                Some(Self::Map(
                    left.iter()
                        .zip(right)
                        .map(|((key, a), (_, b))| (*key, a.join(*b)))
                        .collect(),
                ))
            }
            _ => None,
        }
    }

    /// Every element is something nobody chose at run time.
    fn constant(&self) -> bool {
        match self {
            Self::List(list) => list.iter().all(|value| *value != Value::Unknown),
            Self::Map(map) => map.iter().all(|(_, value)| *value != Value::Unknown),
        }
    }
}

#[derive(Clone)]
struct Binding {
    ty: LocalType,
    value: Value,
    /// Known contents of a collection local; `None` once anything escapes.
    items: Option<Items>,
}

type Locals = BTreeMap<String, Binding>;

/// How a statement completed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Normal,
    /// `return` or `throw`: nothing after it on this path runs.
    Exits,
    /// An unlabelled `break` leaving the innermost `switch`.
    Break,
}

struct Proof<'a, 'tree> {
    source: &'a str,
    root: Node<'tree>,
    remaining: usize,
    texts: Vec<String>,
    /// Start bytes of the methods being interpreted, outermost first.
    calls: Vec<usize>,
    /// The join of the values the current summary's `return`s produced.
    returned: Option<Value>,
    /// The file's method declarations, collected on the first call resolved.
    methods: Option<Vec<Node<'tree>>>,
    /// Start byte of the use being proven. Naming a collection there is the
    /// read in question, not an escape.
    use_at: usize,
}

/// Only a positive proof changes the general classifier's result.
pub(super) fn constant_local(function: Node<'_>, source: &str, name: &str, before: usize) -> bool {
    if *function.language() != tree_sitter_java::LANGUAGE.into() {
        return false;
    }
    // Kotlin and other grammars retain the general resolver, as do incomplete
    // Java trees: recovering from a syntax error is not proof of control flow.
    if !matches!(
        function.kind(),
        "method_declaration" | "constructor_declaration"
    ) || function.has_error()
    {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    let mut root = function;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut proof = Proof {
        source,
        root,
        remaining: MAX_STEPS,
        texts: Vec::new(),
        calls: vec![function.start_byte()],
        returned: None,
        methods: None,
        use_at: before,
    };
    let mut locals = Locals::new();
    proof.before(body, before, &mut locals, 0).is_some()
        && locals.get(name).is_some_and(|binding| match binding.ty {
            // A collection is constant when its whole content is known and
            // every element is: `new ProcessBuilder(argList)`.
            LocalType::List | LocalType::Map => binding.items.as_ref().is_some_and(Items::constant),
            LocalType::Unsupported => false,
            _ => binding.value != Value::Unknown,
        })
}

impl<'tree> Proof<'_, 'tree> {
    fn step(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH || self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(())
    }

    fn text(&self, node: Node<'_>) -> &str {
        node.utf8_text(self.source.as_bytes()).unwrap_or("")
    }

    fn children<'n>(node: Node<'n>) -> Vec<Node<'n>> {
        let mut cursor = node.walk();
        node.named_children(&mut cursor).collect()
    }

    fn intern(&mut self, text: String) -> Value {
        if let Some(index) = self.texts.iter().position(|known| *known == text) {
            return Value::Text(index);
        }
        if self.texts.len() >= MAX_TEXTS || text.len() > MAX_TEXT_LEN {
            return Value::String;
        }
        self.texts.push(text);
        Value::Text(self.texts.len() - 1)
    }

    /// Interpreting a callee rather than the method that holds the use.
    fn in_summary(&self) -> bool {
        self.calls.len() > 1
    }

    /// Execute complete statements before the use, then enter its enclosing
    /// block. Unsupported paths containing the use stop the proof altogether.
    fn before(
        &mut self,
        node: Node<'_>,
        cutoff: usize,
        locals: &mut Locals,
        depth: usize,
    ) -> Option<()> {
        self.step(depth)?;
        if node.end_byte() <= cutoff {
            // A path that has already returned never reaches the use.
            return match self.statement(node, locals, depth + 1)? {
                Flow::Normal => Some(()),
                Flow::Exits | Flow::Break => None,
            };
        }
        match node.kind() {
            "block" => {
                for child in Self::children(node) {
                    if child.start_byte() > cutoff {
                        break;
                    }
                    self.before(child, cutoff, locals, depth + 1)?;
                    if child.end_byte() > cutoff {
                        break;
                    }
                }
                Some(())
            }
            "if_statement" => {
                let condition = node.child_by_field_name("condition")?;
                // A side-effecting guard cannot preserve a previous value.
                self.invalidate_writes(condition, locals, depth + 1)?;
                let value = self.expression(condition, locals, depth + 1)?;
                for (field, selected) in [("consequence", true), ("alternative", false)] {
                    if let Some(branch) = node.child_by_field_name(field) {
                        if branch.byte_range().contains(&cutoff) {
                            if matches!(value, Value::Bool(known) if known != selected) {
                                return None;
                            }
                            return self.before(branch, cutoff, locals, depth + 1);
                        }
                    }
                }
                None
            }
            "try_statement" => {
                // Before a sink in the try body, an exception exits that path.
                // Catch/finally paths, and uses after the try, are not modeled.
                let body = node.child_by_field_name("body")?;
                if body.byte_range().contains(&cutoff) {
                    self.before(body, cutoff, locals, depth + 1)
                } else {
                    None
                }
            }
            "try_with_resources_statement" => {
                // The resources run before the body; a resource initializer
                // may write a local, and a use inside one sees earlier state.
                let resources = node.child_by_field_name("resources")?;
                let body = node.child_by_field_name("body")?;
                self.invalidate_writes(resources, locals, depth + 1)?;
                if resources.byte_range().contains(&cutoff) {
                    Some(())
                } else if body.byte_range().contains(&cutoff) {
                    self.before(body, cutoff, locals, depth + 1)
                } else {
                    None
                }
            }
            "local_variable_declaration" => {
                for child in Self::children(node) {
                    if child.kind() == "variable_declarator" && child.end_byte() <= cutoff {
                        self.declare(node, child, locals, depth + 1)?;
                    } else if child.byte_range().contains(&cutoff) {
                        self.invalidate_writes(child, locals, depth + 1)?;
                    }
                }
                Some(())
            }
            "expression_statement" | "return_statement" | "throw_statement" => {
                // An assignment in an earlier argument of the same call may
                // change the value before this use. Conservatively invalidate
                // every write in this expression, regardless of its position.
                self.invalidate_writes(node, locals, depth + 1)
            }
            "line_comment" | "block_comment" => Some(()),
            _ => None,
        }
    }

    fn statement(&mut self, node: Node<'_>, locals: &mut Locals, depth: usize) -> Option<Flow> {
        self.step(depth)?;
        match node.kind() {
            "block" => {
                let entry_names: Vec<_> = locals.keys().cloned().collect();
                let mut flow = Flow::Normal;
                for child in Self::children(node) {
                    flow = self.statement(child, locals, depth + 1)?;
                    // What follows a return, throw or break is unreachable.
                    if flow != Flow::Normal {
                        break;
                    }
                }
                // Block-local declarations cannot escape their lexical scope.
                locals.retain(|name, _| entry_names.contains(name));
                Some(flow)
            }
            "local_variable_declaration" => {
                for child in Self::children(node) {
                    if child.kind() == "variable_declarator" {
                        self.declare(node, child, locals, depth + 1)?;
                    }
                }
                Some(Flow::Normal)
            }
            "expression_statement" => {
                let expression = node.named_child(0)?;
                if expression.kind() == "assignment_expression" {
                    self.assign(expression, locals, depth + 1)?;
                } else if !(expression.kind() == "method_invocation"
                    && self.mutate(expression, locals, depth + 1)?)
                {
                    self.invalidate_writes(expression, locals, depth + 1)?;
                }
                Some(Flow::Normal)
            }
            "if_statement" => {
                let condition = node.child_by_field_name("condition")?;
                self.invalidate_writes(condition, locals, depth + 1)?;
                let value = self.expression(condition, locals, depth + 1)?;
                let consequence = node.child_by_field_name("consequence")?;
                let alternative = node.child_by_field_name("alternative");
                match value {
                    Value::Bool(true) => self.statement(consequence, locals, depth + 1),
                    Value::Bool(false) => match alternative {
                        Some(branch) => self.statement(branch, locals, depth + 1),
                        None => Some(Flow::Normal),
                    },
                    _ => {
                        let mut left = locals.clone();
                        let mut right = locals.clone();
                        let left_flow = self.statement(consequence, &mut left, depth + 1)?;
                        let right_flow = match alternative {
                            Some(branch) => self.statement(branch, &mut right, depth + 1)?,
                            None => Flow::Normal,
                        };
                        match (left_flow, right_flow) {
                            (Flow::Normal, Flow::Normal) => {
                                for (name, binding) in locals.iter_mut() {
                                    let (left, right) = (left.get(name)?, right.get(name)?);
                                    binding.value = left.value.join(right.value);
                                    binding.items = Items::join(&left.items, &right.items);
                                }
                                Some(Flow::Normal)
                            }
                            // Only the path that carries on shapes what follows.
                            (Flow::Normal, Flow::Exits) => {
                                *locals = left;
                                Some(Flow::Normal)
                            }
                            (Flow::Exits, Flow::Normal) => {
                                *locals = right;
                                Some(Flow::Normal)
                            }
                            (Flow::Exits, Flow::Exits) => Some(Flow::Exits),
                            // A break on only some paths out of a switch.
                            _ => None,
                        }
                    }
                }
            }
            "switch_expression" => self.switch(node, locals, depth + 1),
            "return_statement" => {
                if let Some(value) = node.named_child(0) {
                    self.invalidate_writes(value, locals, depth + 1)?;
                    let value = self.expression(value, locals, depth + 1)?;
                    self.returned = Some(match self.returned {
                        Some(previous) => previous.join(value),
                        None => value,
                    });
                }
                Some(Flow::Exits)
            }
            "throw_statement" => {
                self.invalidate_writes(node, locals, depth + 1)?;
                Some(Flow::Exits)
            }
            // A labelled break may leave a loop this does not model.
            "break_statement" if node.named_child_count() == 0 => Some(Flow::Break),
            "break_statement" | "continue_statement" | "yield_statement" => None,
            "line_comment" | "block_comment" => Some(Flow::Normal),
            // Unsupported statements can write locals but cannot establish a
            // constant. We do not enter loops or exception handlers. In a
            // summary, a return inside one would be a result this never saw.
            _ => {
                if self.in_summary() && Self::contains_return(node) {
                    return None;
                }
                self.invalidate_writes(node, locals, depth + 1)?;
                Some(Flow::Normal)
            }
        }
    }

    fn contains_return(node: Node<'_>) -> bool {
        if node.kind() == "return_statement" {
            return true;
        }
        // A nested class or lambda returns from itself, not from here.
        if matches!(node.kind(), "class_body" | "lambda_expression") {
            return false;
        }
        Self::children(node).into_iter().any(Self::contains_return)
    }

    fn assign(&mut self, expression: Node<'_>, locals: &mut Locals, depth: usize) -> Option<()> {
        let target = expression.child_by_field_name("left")?;
        let right = expression.child_by_field_name("right")?;
        // Array indices and field receivers may contain updates even though
        // the assignment does not target a local.
        self.invalidate_writes(target, locals, depth + 1)?;
        self.invalidate_writes(right, locals, depth + 1)?;
        let value = self.expression(right, locals, depth + 1)?;
        let simple = self.text(expression.child_by_field_name("operator")?) == "=";
        if target.kind() == "identifier" {
            let name = self.text(target).to_string();
            let fresh = self.new_collection(right);
            if let Some(binding) = locals.get_mut(&name) {
                binding.value = if simple {
                    Self::typed(binding.ty, value)
                } else {
                    Value::Unknown
                };
                binding.items = fresh.filter(|items| simple && Self::holds(binding.ty, items));
            }
        }
        Some(())
    }

    /// `list.add(x);`, `list.remove(0);`, `map.put("k", v);` as a statement on
    /// a local collection. `Some(false)` when the call is something else.
    fn mutate(&mut self, call: Node<'_>, locals: &mut Locals, depth: usize) -> Option<bool> {
        let Some(object) = call.child_by_field_name("object") else {
            return Some(false);
        };
        let name = self.text(object).to_string();
        let is_collection = object.kind() == "identifier"
            && locals
                .get(&name)
                .is_some_and(|binding| matches!(binding.ty, LocalType::List | LocalType::Map));
        if !is_collection {
            return Some(false);
        }
        let method = self.text(call.child_by_field_name("name")?).to_string();
        let arguments = Self::children(call.child_by_field_name("arguments")?);
        let mut values = Vec::with_capacity(arguments.len());
        for argument in &arguments {
            self.invalidate_writes(*argument, locals, depth + 1)?;
        }
        for argument in &arguments {
            values.push(self.expression(*argument, locals, depth + 1)?);
        }
        let binding = locals.get_mut(&name)?;
        let Some(items) = binding.items.as_mut() else {
            return Some(true);
        };
        let known = match (items, method.as_str(), values.as_slice()) {
            (Items::List(list), "add", [value]) if list.len() < MAX_ELEMENTS => {
                list.push(*value);
                true
            }
            (Items::List(list), "remove", [Value::Int(index)])
                if usize::try_from(*index).is_ok_and(|index| index < list.len()) =>
            {
                list.remove(usize::try_from(*index).ok()?);
                true
            }
            (Items::Map(map), "put", [Value::Text(key), value]) => {
                if let Some(entry) = map.iter_mut().find(|(known, _)| known == key) {
                    entry.1 = *value;
                    true
                } else if map.len() < MAX_ELEMENTS {
                    map.push((*key, *value));
                    true
                } else {
                    false
                }
            }
            (Items::Map(map), "remove", [Value::Text(key)]) => {
                map.retain(|(known, _)| known != key);
                true
            }
            (Items::List(list), "clear", []) => {
                list.clear();
                true
            }
            (Items::Map(map), "clear", []) => {
                map.clear();
                true
            }
            _ => false,
        };
        if !known {
            binding.items = None;
        }
        Some(true)
    }

    /// `switch (selector) { case …: … break; … }` on a known selector runs the
    /// matching group and falls through until a break, as Java does.
    fn switch(&mut self, node: Node<'_>, locals: &mut Locals, depth: usize) -> Option<Flow> {
        let condition = node.child_by_field_name("condition")?;
        self.invalidate_writes(condition, locals, depth + 1)?;
        let selector = self.expression(condition, locals, depth + 1)?;
        let groups = Self::children(node.child_by_field_name("body")?);
        let classic = groups
            .iter()
            .all(|group| group.kind() == "switch_block_statement_group");
        if !selector.is_exact() || !classic {
            if self.in_summary() && Self::contains_return(node) {
                return None;
            }
            self.invalidate_writes(node, locals, depth + 1)?;
            return Some(Flow::Normal);
        }
        let mut matched = None;
        let mut fallback = None;
        for (index, group) in groups.iter().enumerate() {
            for label in Self::children(*group)
                .into_iter()
                .filter(|child| child.kind() == "switch_label")
            {
                let cases = Self::children(label);
                if cases.is_empty() {
                    fallback = Some(index);
                    continue;
                }
                for case in cases {
                    // Patterns and guards are not constants to compare.
                    if matches!(
                        case.kind(),
                        "pattern" | "guard" | "type_pattern" | "record_pattern"
                    ) {
                        return None;
                    }
                    let value = self.expression(case, locals, depth + 1)?;
                    let equal = match (selector.numeric(), value.numeric()) {
                        (Some(left), Some(right)) => left == right,
                        _ if value.is_exact() => selector == value,
                        // A label this cannot evaluate might be the match.
                        _ => return None,
                    };
                    if equal && matched.is_none() {
                        matched = Some(index);
                    }
                }
            }
        }
        let Some(first) = matched.or(fallback) else {
            return Some(Flow::Normal);
        };
        let entry_names: Vec<_> = locals.keys().cloned().collect();
        let mut flow = Flow::Normal;
        'groups: for group in &groups[first..] {
            for statement in Self::children(*group)
                .into_iter()
                .filter(|child| child.kind() != "switch_label")
            {
                flow = self.statement(statement, locals, depth + 1)?;
                if flow != Flow::Normal {
                    break 'groups;
                }
            }
        }
        locals.retain(|name, _| entry_names.contains(name));
        Some(match flow {
            Flow::Break => Flow::Normal,
            other => other,
        })
    }

    fn declare(
        &mut self,
        declaration: Node<'_>,
        declarator: Node<'_>,
        locals: &mut Locals,
        depth: usize,
    ) -> Option<()> {
        self.step(depth)?;
        let name = self
            .text(declarator.child_by_field_name("name")?)
            .to_string();
        if locals.contains_key(&name) || locals.len() >= MAX_LOCALS {
            return None;
        }
        let ty = LocalType::of(self.text(declaration.child_by_field_name("type")?));
        // `String[] names` declares an array, whatever its element type.
        let ty = if declarator.child_by_field_name("dimensions").is_some() {
            LocalType::Unsupported
        } else {
            ty
        };
        let (value, items) = match declarator.child_by_field_name("value") {
            Some(value) => {
                self.invalidate_writes(value, locals, depth + 1)?;
                let items = self
                    .new_collection(value)
                    .filter(|items| Self::holds(ty, items));
                (
                    Self::typed(ty, self.expression(value, locals, depth + 1)?),
                    items,
                )
            }
            None => (Value::Unknown, None),
        };
        locals.insert(name, Binding { ty, value, items });
        Some(())
    }

    /// `new java.util.ArrayList<String>()`: an empty collection nobody else
    /// holds. Copy constructors and anonymous subclasses are not.
    fn new_collection(&self, node: Node<'_>) -> Option<Items> {
        if node.kind() != "object_creation_expression"
            || Self::children(node)
                .iter()
                .any(|child| child.kind() == "class_body")
            || node.named_child_count() == 0
            || node.child_by_field_name("arguments")?.named_child_count() != 0
        {
            return None;
        }
        let created = self.text(node.child_by_field_name("type")?);
        match created.split('<').next().unwrap_or(created).trim() {
            "ArrayList" | "java.util.ArrayList" => Some(Items::List(Vec::new())),
            "HashMap" | "java.util.HashMap" => Some(Items::Map(Vec::new())),
            _ => None,
        }
    }

    fn holds(ty: LocalType, items: &Items) -> bool {
        matches!(
            (ty, items),
            (LocalType::List, Items::List(_)) | (LocalType::Map, Items::Map(_))
        )
    }

    fn typed(ty: LocalType, value: Value) -> Value {
        match (ty, value) {
            (LocalType::Int, Value::Int(_) | Value::Constant)
            | (LocalType::Bool, Value::Bool(_) | Value::Constant)
            | (LocalType::Char, Value::Char(_) | Value::Constant)
            | (LocalType::String, Value::Text(_) | Value::String) => value,
            // A constant of unknown type assigned to a String is a string.
            (LocalType::String, Value::Constant) => Value::String,
            _ => Value::Unknown,
        }
    }

    fn invalidate_writes(
        &mut self,
        node: Node<'_>,
        locals: &mut Locals,
        depth: usize,
    ) -> Option<()> {
        self.step(depth)?;
        if matches!(node.kind(), "assignment_expression" | "update_expression") {
            let target = node
                .child_by_field_name("left")
                .or_else(|| node.named_child(0));
            if let Some(target) = target.filter(|target| target.kind() == "identifier") {
                if let Some(binding) = locals.get_mut(self.text(target)) {
                    binding.value = Value::Unknown;
                    binding.items = None;
                }
            }
        }
        // A collection named anywhere but as the receiver of a read may be
        // changed or aliased there, so its contents are no longer known.
        if node.kind() == "identifier"
            && node.start_byte() != self.use_at
            && !self.is_read_receiver(node)
        {
            if let Some(binding) = locals.get_mut(self.text(node)) {
                binding.items = None;
            }
        }
        for child in Self::children(node) {
            self.invalidate_writes(child, locals, depth + 1)?;
        }
        Some(())
    }

    /// `list.get(1)`, `map.get("k")`, `list.size()`: reads that change nothing.
    fn is_read_receiver(&self, node: Node<'_>) -> bool {
        node.parent().is_some_and(|call| {
            call.kind() == "method_invocation"
                && call.child_by_field_name("object") == Some(node)
                && call
                    .child_by_field_name("name")
                    .is_some_and(|name| matches!(self.text(name), "get" | "size"))
        })
    }

    fn expression(&mut self, node: Node<'_>, locals: &Locals, depth: usize) -> Option<Value> {
        self.step(depth)?;
        let value = match node.kind() {
            "parenthesized_expression" => {
                self.expression(node.named_child(0)?, locals, depth + 1)?
            }
            "string_literal" => {
                // Java's grammar also places template interpolation inside
                // string literals. A literal is constant only when every
                // named child is ordinary text or an escape; interpolation
                // and future unsupported child kinds remain unknown. Only
                // escape-free single-line literals get a known value.
                let parts = Self::children(node);
                if parts.iter().all(|child| child.kind() == "string_fragment") {
                    let text: String = parts.iter().map(|part| self.text(*part)).collect();
                    self.intern(text)
                } else if parts.iter().all(|child| {
                    matches!(
                        child.kind(),
                        "string_fragment" | "multiline_string_fragment" | "escape_sequence"
                    )
                }) {
                    Value::String
                } else {
                    Value::Unknown
                }
            }
            "character_literal" => {
                // `'A'`: one unescaped code unit. Escapes are constant but
                // their value is not decoded here.
                let inner = self.text(node).strip_prefix('\'')?.strip_suffix('\'')?;
                let mut units = inner.encode_utf16();
                match (units.next(), units.next(), inner.starts_with('\\')) {
                    (Some(unit), None, false) => Value::Char(unit),
                    _ => Value::Constant,
                }
            }
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            "decimal_integer_literal" => {
                // Only ordinary decimal int literals: long, hexadecimal and
                // suffix/promotion semantics remain outside this proof.
                self.text(node)
                    .parse::<i32>()
                    .map(Value::Int)
                    .unwrap_or(Value::Unknown)
            }
            "identifier" => locals
                .get(self.text(node))
                .map(|binding| binding.value)
                .unwrap_or(Value::Unknown),
            // `Utils.TESTFILES_DIR`: a compile-time constant by the naming
            // convention the general classifier also applies to members.
            "field_access" => {
                let field = node.child_by_field_name("field")?;
                if Self::screaming_case(self.text(field)) {
                    Value::Constant
                } else {
                    Value::Unknown
                }
            }
            // `(String) map.get("k")` restates the type of the same value.
            "cast_expression" => {
                let value =
                    self.expression(node.child_by_field_name("value")?, locals, depth + 1)?;
                let target = self.text(node.child_by_field_name("type")?);
                match target {
                    "String" | "java.lang.String" | "Object" | "java.lang.Object" => value,
                    _ if value != Value::Unknown => Value::Constant,
                    _ => Value::Unknown,
                }
            }
            "unary_expression" => {
                let operand =
                    self.expression(node.child_by_field_name("operand")?, locals, depth + 1)?;
                match (self.text(node.child_by_field_name("operator")?), operand) {
                    ("!", Value::Bool(value)) => Value::Bool(!value),
                    ("-", Value::Int(value)) => Value::Int(value.wrapping_neg()),
                    ("+", Value::Int(value)) => Value::Int(value),
                    _ => Value::Unknown,
                }
            }
            "binary_expression" => {
                let left = self.expression(node.child_by_field_name("left")?, locals, depth + 1)?;
                let right =
                    self.expression(node.child_by_field_name("right")?, locals, depth + 1)?;
                let operator = self.text(node.child_by_field_name("operator")?).to_string();
                match (operator.as_str(), left, right) {
                    ("+", Value::Text(left), Value::Text(right)) => {
                        let joined = format!("{}{}", self.texts[left], self.texts[right]);
                        self.intern(joined)
                    }
                    _ => Self::binary(&operator, left, right),
                }
            }
            "ternary_expression" => {
                let condition =
                    self.expression(node.child_by_field_name("condition")?, locals, depth + 1)?;
                let left = node.child_by_field_name("consequence")?;
                let right = node.child_by_field_name("alternative")?;
                match condition {
                    Value::Bool(true) => self.expression(left, locals, depth + 1)?,
                    Value::Bool(false) => self.expression(right, locals, depth + 1)?,
                    _ => self
                        .expression(left, locals, depth + 1)?
                        .join(self.expression(right, locals, depth + 1)?),
                }
            }
            "method_invocation" => self.invocation(node, locals, depth + 1)?,
            _ => Value::Unknown,
        };
        Some(value)
    }

    fn screaming_case(name: &str) -> bool {
        name.len() >= 2
            && name.chars().any(|c| c.is_ascii_uppercase())
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    }

    fn invocation(&mut self, call: Node<'_>, locals: &Locals, depth: usize) -> Option<Value> {
        let method = self.text(call.child_by_field_name("name")?).to_string();
        let arguments = Self::children(call.child_by_field_name("arguments")?);
        let object = call.child_by_field_name("object");

        // Reads of a local collection whose contents are known.
        if let Some(items) = object
            .filter(|object| object.kind() == "identifier")
            .and_then(|object| locals.get(self.text(object)))
            .and_then(|binding| binding.items.clone())
        {
            let mut values = Vec::with_capacity(arguments.len());
            for argument in &arguments {
                values.push(self.expression(*argument, locals, depth + 1)?);
            }
            return Some(match (&items, method.as_str(), values.as_slice()) {
                (Items::List(list), "get", [Value::Int(index)]) => usize::try_from(*index)
                    .ok()
                    .and_then(|index| list.get(index).copied())
                    .unwrap_or(Value::Unknown),
                (Items::List(list), "size", []) => Value::Int(i32::try_from(list.len()).ok()?),
                // A missing key reads null, which is not a value to vouch for.
                (Items::Map(map), "get", [Value::Text(key)]) => map
                    .iter()
                    .find(|(known, _)| known == key)
                    .map(|(_, value)| *value)
                    .unwrap_or(Value::Unknown),
                (Items::Map(map), "size", []) => Value::Int(i32::try_from(map.len()).ok()?),
                _ => Value::Unknown,
            });
        }

        // `"ABC".charAt(1)` on a string whose content is known.
        if method == "charAt" && arguments.len() == 1 {
            let receiver = self.expression(object?, locals, depth + 1)?;
            let index = self.expression(arguments[0], locals, depth + 1)?;
            return Some(match (receiver, index) {
                (Value::Text(text), Value::Int(index)) => usize::try_from(index)
                    .ok()
                    .and_then(|index| self.texts[text].encode_utf16().nth(index))
                    .map_or(Value::Unknown, Value::Char),
                _ => Value::Unknown,
            });
        }

        self.summary(call, &method, &arguments, locals, depth)
    }

    /// The value a same-file method returns for these arguments, when exactly
    /// one declaration can be the target and its every return is evaluated.
    fn summary(
        &mut self,
        call: Node<'_>,
        method: &str,
        arguments: &[Node<'_>],
        locals: &Locals,
        depth: usize,
    ) -> Option<Value> {
        if self.calls.len() > MAX_CALL_DEPTH {
            return Some(Value::Unknown);
        }
        let Some(target) = self.resolve(call, method, arguments.len()) else {
            return Some(Value::Unknown);
        };
        if self.calls.contains(&target.start_byte()) {
            return Some(Value::Unknown);
        }
        let mut values = Vec::with_capacity(arguments.len());
        for argument in arguments {
            values.push(self.expression(*argument, locals, depth + 1)?);
        }
        let (Some(body), Some(parameters)) = (
            target.child_by_field_name("body"),
            target.child_by_field_name("parameters"),
        ) else {
            return Some(Value::Unknown);
        };
        let mut callee = Locals::new();
        for (parameter, value) in Self::children(parameters).into_iter().zip(values) {
            let ty = LocalType::of(self.text(parameter.child_by_field_name("type")?));
            let name = self
                .text(parameter.child_by_field_name("name")?)
                .to_string();
            let value = if parameter.child_by_field_name("dimensions").is_some() {
                Value::Unknown
            } else {
                Self::typed(ty, value)
            };
            callee.insert(
                name,
                Binding {
                    ty,
                    value,
                    items: None,
                },
            );
        }
        let returns = LocalType::of(self.text(target.child_by_field_name("type")?));

        self.calls.push(target.start_byte());
        let saved = self.returned.take();
        let flow = self.statement(body, &mut callee, depth + 1);
        let returned = self.returned.take();
        self.returned = saved;
        self.calls.pop();

        match flow {
            // Every path ended in a return this evaluated.
            Some(Flow::Exits) => Some(Self::typed(returns, returned.unwrap_or(Value::Unknown))),
            // Out of budget: the whole proof declines, as it does elsewhere.
            None if self.remaining == 0 => None,
            _ => Some(Value::Unknown),
        }
    }

    /// The one method a call can dispatch to, or `None`.
    fn resolve(&mut self, call: Node<'_>, method: &str, arity: usize) -> Option<Node<'tree>> {
        let root = self.root;
        let methods = self.methods.get_or_insert_with(|| methods_of(root));
        resolve_in(methods, self.source, call, method, arity)
    }

    fn binary(operator: &str, left: Value, right: Value) -> Value {
        use Value::*;
        if let (Some(a), Some(b)) = (left.numeric(), right.numeric()) {
            return match operator {
                "+" => Int(a.wrapping_add(b)),
                "-" => Int(a.wrapping_sub(b)),
                "*" => Int(a.wrapping_mul(b)),
                "/" if b != 0 => Int(a.wrapping_div(b)),
                "%" if b != 0 => Int(a.wrapping_rem(b)),
                ">" => Bool(a > b),
                ">=" => Bool(a >= b),
                "<" => Bool(a < b),
                "<=" => Bool(a <= b),
                "==" => Bool(a == b),
                "!=" => Bool(a != b),
                _ => Unknown,
            };
        }
        match (operator, left, right) {
            ("==", Bool(a), Bool(b)) => Bool(a == b),
            ("!=", Bool(a), Bool(b)) => Bool(a != b),
            ("&&", Bool(a), Bool(b)) => Bool(a && b),
            ("||", Bool(a), Bool(b)) => Bool(a || b),
            ("+", value, other) | ("+", other, value) if value.is_string() && other != Unknown => {
                String
            }
            _ => Unknown,
        }
    }
}

/// The one same-file method a Java call can dispatch to, or `None`.
///
/// Exactly one declaration in the file may match the name and arity, and it
/// must be impossible to override from the call site: `private` or `static`
/// in an enclosing class for an unqualified or `this.` call, or any method of
/// the class a `new Inner()` receiver creates.
pub(super) fn resolve_call<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "method_invocation" || *call.language() != tree_sitter_java::LANGUAGE.into() {
        return None;
    }
    let mut root = call;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let method = call
        .child_by_field_name("name")?
        .utf8_text(source.as_bytes())
        .ok()?;
    let arity = call.child_by_field_name("arguments")?.named_child_count();
    if !call
        .child_by_field_name("object")
        .is_none_or(|object| matches!(object.kind(), "this" | "object_creation_expression"))
    {
        return None;
    }
    resolve_in(&methods_of(root), source, call, method, arity)
}

/// Every method declaration in the file, in document order.
fn methods_of(root: Node<'_>) -> Vec<Node<'_>> {
    let mut found = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "method_declaration" {
            found.push(node);
        }
        stack.extend(Proof::children(node));
    }
    found
}

fn resolve_in<'tree>(
    methods: &[Node<'tree>],
    source: &str,
    call: Node<'_>,
    method: &str,
    arity: usize,
) -> Option<Node<'tree>> {
    let text = |node: Node<'_>| node.utf8_text(source.as_bytes()).unwrap_or("");
    // Only these receivers can name a same-file method that nothing
    // overrides; rejecting the rest first spares walking the file for
    // `response.getWriter()` and every other ordinary call.
    if !call
        .child_by_field_name("object")
        .is_none_or(|object| matches!(object.kind(), "this" | "object_creation_expression"))
    {
        return None;
    }
    let mut found = None;
    for node in methods {
        if node
            .child_by_field_name("name")
            .is_some_and(|name| text(name) == method)
        {
            let parameters = Proof::children(node.child_by_field_name("parameters")?);
            if parameters
                .iter()
                .any(|parameter| parameter.kind() != "formal_parameter")
            {
                return None;
            }
            if parameters.len() == arity {
                // Overloads with the same arity are not resolved by type.
                if found.replace(*node).is_some() {
                    return None;
                }
            }
        }
    }
    let target = found?;
    let class = target
        .parent()
        .filter(|body| body.kind() == "class_body")?
        .parent()?;
    if class.kind() != "class_declaration" {
        return None;
    }
    let modifiers = Proof::children(target)
        .into_iter()
        .find(|child| child.kind() == "modifiers")
        .map(|modifiers| {
            text(modifiers)
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if modifiers
        .iter()
        .any(|word| word == "abstract" || word == "native")
    {
        return None;
    }
    match call.child_by_field_name("object") {
        // `doSomething(…)` or `this.doSomething(…)`: a private or static
        // method of an enclosing class cannot be overridden.
        None => {
            let fixed = modifiers
                .iter()
                .any(|word| word == "private" || word == "static");
            let encloses = class.byte_range().contains(&call.start_byte());
            (fixed && encloses).then_some(target)
        }
        Some(object) if object.kind() == "this" => {
            let fixed = modifiers
                .iter()
                .any(|word| word == "private" || word == "static");
            let encloses = class.byte_range().contains(&call.start_byte());
            (fixed && encloses).then_some(target)
        }
        // `new Test().doSomething(…)`: the receiver is exactly that class.
        Some(object) if object.kind() == "object_creation_expression" => {
            if Proof::children(object)
                .iter()
                .any(|child| child.kind() == "class_body")
            {
                return None;
            }
            let created = text(object.child_by_field_name("type")?);
            let created = created.split('<').next().unwrap_or(created).trim();
            let name = text(class.child_by_field_name("name")?);
            (created == name).then_some(target)
        }
        _ => None,
    }
}

#[cfg(all(test, feature = "grammar-java"))]
mod proofs {
    /// Whether `name` is proven constant at `consume(name)` in `source`.
    fn proves(source: &str, name: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "fixture must parse:\n{source}"
        );
        let call = format!("consume({name})");
        let offset = source.find(&call).expect("fixture has the use") + "consume(".len();
        let function =
            super::super::dataflow::enclosing_function(tree.root_node(), offset).unwrap();
        super::constant_local(function, source, name, offset)
    }

    fn method(body: &str) -> String {
        format!("class Servlet {{ void doPost(String param) {{ {body} }} }}")
    }

    #[test]
    fn a_branch_that_returns_does_not_block_the_proof() {
        assert!(proves(
            &method(
                r#"int found = param.indexOf("x");
                   if (found == -1) { log(found); return; }
                   String bar; int num = 86;
                   if ((7 * 42) - num > 200) bar = "safe"; else bar = param;
                   consume(bar);"#
            ),
            "bar"
        ));
    }

    #[test]
    fn a_returning_branch_does_not_hide_the_path_that_carries_on() {
        // The branch that continues assigned the parameter.
        assert!(!proves(
            &method(
                r#"String bar = "safe";
                   if (param.isEmpty()) { return; } else { bar = param; }
                   consume(bar);"#
            ),
            "bar"
        ));
    }

    #[test]
    fn a_switch_on_a_known_selector_runs_only_the_matching_case() {
        let switch = |index: u32| {
            method(&format!(
                r#"String bar; String guess = "ABC";
                   char target = guess.charAt({index});
                   switch (target) {{
                       case 'A': bar = param; break;
                       case 'B': bar = "bob"; break;
                       case 'C':
                       case 'D': bar = param; break;
                       default: bar = "uncle"; break;
                   }}
                   consume(bar);"#
            ))
        };
        assert!(proves(&switch(1), "bar"), "'B' assigns a constant");
        assert!(!proves(&switch(0), "bar"), "'A' assigns the parameter");
        assert!(
            !proves(&switch(2), "bar"),
            "'C' falls through to the parameter"
        );
    }

    #[test]
    fn a_switch_falls_through_until_a_break() {
        assert!(!proves(
            &method(
                r#"String bar; int key = 1;
                   switch (key) { case 1: bar = "safe"; case 2: bar = param; break; default: bar = "x"; }
                   consume(bar);"#
            ),
            "bar"
        ));
    }

    #[test]
    fn a_switch_on_an_unknown_selector_proves_nothing() {
        assert!(!proves(
            &method(
                r#"String bar = "safe";
                   switch (param.charAt(0)) { case 'A': bar = param; break; default: break; }
                   consume(bar);"#
            ),
            "bar"
        ));
    }

    #[test]
    fn a_list_read_after_removal_follows_the_shifted_index() {
        let list = |index: u32| {
            method(&format!(
                r#"java.util.List<String> values = new java.util.ArrayList<String>();
                   values.add("safe"); values.add(param); values.add("moresafe");
                   values.remove(0);
                   String bar = values.get({index});
                   consume(bar);"#
            ))
        };
        assert!(proves(&list(1), "bar"), "index 1 is now \"moresafe\"");
        assert!(!proves(&list(0), "bar"), "index 0 is now the parameter");
    }

    #[test]
    fn a_list_that_escapes_is_forgotten() {
        for escape in [
            "fill(values);",
            "java.util.List<String> alias = values; alias.add(param);",
        ] {
            let source = method(&format!(
                r#"java.util.List<String> values = new java.util.ArrayList<String>();
                   values.add("safe");
                   {escape}
                   String bar = values.get(0);
                   consume(bar);"#
            ));
            assert!(!proves(&source, "bar"), "{escape}");
        }
    }

    #[test]
    fn a_map_read_returns_what_its_literal_key_holds() {
        let map = |key: &str| {
            method(&format!(
                r#"java.util.HashMap<String, Object> map = new java.util.HashMap<String, Object>();
                   map.put("keyA", "a_Value"); map.put("keyB", param);
                   String bar = (String) map.get("{key}");
                   consume(bar);"#
            ))
        };
        assert!(proves(&map("keyA"), "bar"));
        assert!(!proves(&map("keyB"), "bar"));
        assert!(!proves(&map("missing"), "bar"), "a missing key reads null");
    }

    #[test]
    fn a_list_of_constants_is_constant_even_when_built_on_two_paths() {
        assert!(proves(
            &method(
                r#"java.util.List<String> args = new java.util.ArrayList<String>();
                   if (System.getProperty("os.name").startsWith("Windows")) { args.add("cmd.exe"); args.add("/c"); }
                   else { args.add("sh"); args.add("-c"); }
                   args.add("echo hello");
                   consume(args);"#
            ),
            "args"
        ));
        assert!(!proves(
            &method(
                r#"java.util.List<String> args = new java.util.ArrayList<String>();
                   args.add("sh"); args.add(param);
                   consume(args);"#
            ),
            "args"
        ));
    }

    #[test]
    fn a_private_static_helper_is_evaluated_with_the_callers_arguments() {
        let source = r#"class Servlet {
            void doPost(String param) { String bar = doSomething(param); consume(bar); }
            private static String doSomething(String param) {
                String bar; int num = 106;
                bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;
                return bar;
            }
        }"#;
        assert!(proves(source, "bar"));
        let unsafe_helper = source.replace("> 200", "< 200");
        assert!(!proves(&unsafe_helper, "bar"));
    }

    #[test]
    fn an_inner_class_helper_is_evaluated_through_new() {
        let source = r#"class Servlet {
            void doPost(String param) { String bar = new Test().doSomething(param); consume(bar); }
            private class Test {
                public String doSomething(String param) {
                    String bar = "alsosafe";
                    if (param != null) {
                        java.util.List<String> values = new java.util.ArrayList<String>();
                        values.add("safe"); values.add(param); values.add("moresafe");
                        values.remove(0);
                        bar = values.get(1);
                    }
                    return bar;
                }
            }
        }"#;
        assert!(proves(source, "bar"));
    }

    #[test]
    fn a_helper_that_could_be_overridden_or_overloaded_is_not_followed() {
        // Public instance method called unqualified: a subclass may override it.
        let overridable = r#"class Servlet {
            void doPost(String param) { String bar = helper(param); consume(bar); }
            public String helper(String param) { return "safe"; }
        }"#;
        assert!(!proves(overridable, "bar"));
        // Two same-arity overloads are not told apart by type.
        let overloaded = r#"class Servlet {
            void doPost(String param) { String bar = helper(param); consume(bar); }
            private static String helper(String param) { return "safe"; }
            private static String helper(Integer param) { return "x"; }
        }"#;
        assert!(!proves(overloaded, "bar"));
    }

    #[test]
    fn a_helper_returning_from_inside_a_loop_is_not_summarized() {
        let source = r#"class Servlet {
            void doPost(String param) { String bar = helper(param); consume(bar); }
            private static String helper(String param) {
                for (int i = 0; i < 3; i++) { if (i == 2) return param; }
                return "safe";
            }
        }"#;
        assert!(!proves(source, "bar"));
    }

    #[test]
    fn recursion_is_not_followed() {
        let source = r#"class Servlet {
            void doPost(String param) { String bar = helper(param); consume(bar); }
            private static String helper(String param) { return helper(param); }
        }"#;
        assert!(!proves(source, "bar"));
    }

    #[test]
    fn a_screaming_case_field_is_a_constant_and_a_try_with_resources_is_entered() {
        assert!(proves(
            &method(
                r#"String bar = "safe";
                   String fileName = Utils.TESTFILES_DIR + bar;
                   try (java.io.FileInputStream in = open(fileName)) { consume(fileName); }"#
            ),
            "fileName"
        ));
        assert!(!proves(
            &method(r#"String fileName = Utils.testFilesDir + "x"; consume(fileName);"#),
            "fileName"
        ));
    }
}
