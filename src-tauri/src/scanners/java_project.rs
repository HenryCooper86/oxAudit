//! The Java types and methods a scan target declares, indexed across its files.
//!
//! The classifier reads one file at a time. A servlet that writes
//!
//! ```java
//! String param = scr.getTheValue("key");
//! ```
//!
//! cannot be judged from that file: whether `param` is a constant depends on
//! what `getTheValue` returns, and that is written in another file. This index
//! says which method a call can reach, so the classifier can read the callee's
//! `return` statements with its parameters bound to the caller's arguments.
//!
//! What a call can reach is decided three ways, from most to least certain:
//!
//! - `Utils.helper(x)`: a static method of a project class. Exactly one target.
//! - `new Request(r).value()`, or a local only ever set to `new Request(r)`:
//!   the runtime class is the one constructed. Exactly one target.
//! - `thing.doSomething(x)` with `thing` declared as a project type: every
//!   implementation in that type's subtypes declared in the project.
//!
//! The last is a closed-world assumption: that a type the project declares is
//! implemented only by the project. It is the assumption every class-hierarchy
//! analysis makes, and the places it fails are declined rather than guessed:
//!
//! - an interface nobody in the project implements (a framework generates it);
//! - a supertype outside the project (a library may supply the method);
//! - an interface a lambda could implement, when some lambda or method
//!   reference in the project could be converted to it. A lambda does not name
//!   what it implements, so its context decides: a declaration, assignment,
//!   `return` or cast says which type, and a project method's parameter says
//!   which type an argument becomes. A JDK method such as `forEach` or `filter`
//!   takes a JDK interface. Anywhere else, the lambda could be anything;
//! - any project that builds dynamic proxies;
//! - any file that did not parse cleanly, two files that declare the same
//!   type, and an index that hit its budget.
//!
//! A declined call is not followed, which leaves the classifier where it was
//! without this index: an unresolved value, and a finding that is reported.

#[cfg(not(feature = "grammar-java"))]
mod unavailable {
    use std::path::Path;

    /// Without the Java grammar nothing is indexed and no call is followed.
    #[derive(Debug, Default)]
    pub struct JavaProject;

    impl JavaProject {
        pub fn from_paths<'a>(_paths: impl IntoIterator<Item = &'a Path>) -> Self {
            Self
        }
    }
}

#[cfg(not(feature = "grammar-java"))]
pub use unavailable::JavaProject;

#[cfg(feature = "grammar-java")]
pub use available::{JavaProject, MethodRef};

#[cfg(feature = "grammar-java")]
mod available {
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use rayon::prelude::*;
    use tree_sitter::{Node, Parser, Tree};

    /// Past this many files the index stops and follows nothing.
    const MAX_FILES: usize = 50_000;
    /// A Java file past this is generated, and is not indexed.
    const MAX_FILE_BYTES: u64 = 1024 * 1024;
    /// Past this much source in total the index stops and follows nothing.
    const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
    /// Parsed callee files kept for reuse; past this they are parsed per use.
    const MAX_CACHED_FILES: usize = 1024;
    /// Supertype chains are acyclic in valid Java; this bounds invalid input.
    const MAX_CHAIN: usize = 64;

    /// One indexed source file, parsed again only when a call reaches it.
    pub struct ParsedFile {
        pub source: String,
        pub tree: Tree,
    }

    /// A method a call can reach: where it is declared.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct MethodRef {
        file: usize,
        start: usize,
        end: usize,
        name: String,
        arity: usize,
    }

    #[derive(Debug)]
    struct FileFacts {
        path: PathBuf,
        package: String,
        imports: Vec<Import>,
    }

    #[derive(Debug, Clone)]
    struct Import {
        path: String,
        on_demand: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Class,
        Interface,
        Enum,
        Record,
        /// `new T() { … }` and an enum constant with a body.
        Anonymous,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Super {
        Project(usize),
        /// Declared outside the project: anything it does is unknown.
        Library,
    }

    #[derive(Debug)]
    struct MethodFacts {
        name: String,
        /// Each parameter's type as written.
        parameter_types: Vec<String>,
        /// Type parameters in scope at the declaration: its own and those of
        /// the types around it.
        type_variables: Vec<String>,
        arity: usize,
        start: usize,
        end: usize,
        has_body: bool,
        is_static: bool,
        is_default: bool,
    }

    #[derive(Debug)]
    struct TypeFacts {
        /// `None` for a local or anonymous class, which nothing can name.
        fqn: Option<String>,
        file: usize,
        kind: Kind,
        is_abstract: bool,
        /// The types enclosing this one, innermost first, for resolving the
        /// names its own declaration uses.
        enclosing: Vec<String>,
        written_superclass: Option<String>,
        written_interfaces: Vec<String>,
        /// Set directly for an enum constant body, whose supertype is the
        /// enum around it rather than a name to resolve.
        fixed_super: Option<String>,
        superclass: Option<Super>,
        interfaces: Vec<Super>,
        methods: Vec<MethodFacts>,
    }

    /// Where a lambda or method reference appears, which decides the
    /// interface it implements.
    #[derive(Debug)]
    enum LambdaContext {
        /// Converted to a type written right there: a declaration, an
        /// assignment, a `return` or a cast.
        Declared {
            written: String,
            shadowed: bool,
            enclosing: Vec<String>,
        },
        /// Passed as argument `position` of a call to `method`.
        Argument {
            method: String,
            arity: usize,
            position: usize,
        },
        /// Anywhere else: it could implement anything.
        Unknown,
    }

    #[derive(Debug)]
    struct LambdaFacts {
        file: usize,
        /// Parameters taken; `None` for a method reference.
        arity: Option<usize>,
        context: LambdaContext,
    }

    /// A lambda or method reference that could implement a project
    /// interface: its arity (`None`: any) and that interface (`None`: any).
    type Possible = (Option<usize>, Option<usize>);

    /// See the module documentation.
    pub struct JavaProject {
        /// False when a budget was hit or a file did not parse: then no
        /// call is followed, because a missing file could hold a subtype.
        complete: bool,
        files: Vec<FileFacts>,
        types: Vec<TypeFacts>,
        by_fqn: HashMap<String, usize>,
        subtypes: Vec<Vec<usize>>,
        /// Lambdas and method references that may implement a project
        /// interface, decided once the whole project is indexed.
        lambdas: Vec<Possible>,
        proxies: bool,
        cache: Vec<OnceLock<Option<Arc<ParsedFile>>>>,
        cached: AtomicUsize,
    }

    impl Default for JavaProject {
        fn default() -> Self {
            Self {
                complete: true,
                files: Vec::new(),
                types: Vec::new(),
                by_fqn: HashMap::new(),
                subtypes: Vec::new(),
                lambdas: Vec::new(),
                proxies: false,
                cache: Vec::new(),
                cached: AtomicUsize::new(0),
            }
        }
    }

    impl std::fmt::Debug for JavaProject {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("JavaProject")
                .field("complete", &self.complete)
                .field("files", &self.files.len())
                .field("types", &self.types.len())
                .finish()
        }
    }

    /// What one file contributes, before names are resolved across files.
    struct RawFile {
        path: PathBuf,
        package: String,
        imports: Vec<Import>,
        types: Vec<TypeFacts>,
        damaged: bool,
        lambdas: Vec<LambdaFacts>,
        proxies: bool,
    }

    fn parse(source: &str) -> Option<Tree> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .ok()?;
        parser.parse(source, None)
    }

    fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
        node.utf8_text(source.as_bytes()).unwrap_or("")
    }

    fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|child| !child.kind().ends_with("comment"))
            .collect()
    }

    fn modifiers(node: Node<'_>, source: &str) -> Vec<String> {
        named_children(node)
            .into_iter()
            .find(|child| child.kind() == "modifiers")
            .map(|modifiers| {
                let mut cursor = modifiers.walk();
                modifiers
                    .children(&mut cursor)
                    .filter(|word| !word.kind().contains("annotation"))
                    .map(|word| text(word, source).to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `Map<String, List<X>>` -> `Map`; `pkg.Outer.Inner` is kept whole.
    /// `None` for an array, a primitive or `var`.
    fn type_name(written: &str) -> Option<String> {
        let mut name = String::new();
        let mut depth = 0usize;
        for character in written.chars() {
            match character {
                '<' => depth += 1,
                '>' => depth = depth.saturating_sub(1),
                '[' if depth == 0 => return None,
                character if depth == 0 && !character.is_whitespace() => name.push(character),
                _ => {}
            }
        }
        let starts_upper = name
            .rsplit('.')
            .next()
            .and_then(|last| last.chars().next())
            .is_some_and(char::is_uppercase);
        (starts_upper
            && name
                .split('.')
                .all(|segment| !segment.is_empty() && segment.chars().all(is_identifier_char)))
        .then_some(name)
    }

    fn is_identifier_char(character: char) -> bool {
        character.is_alphanumeric() || character == '_' || character == '$'
    }

    fn package_and_imports(root: Node<'_>, source: &str) -> (String, Vec<Import>) {
        let mut package = String::new();
        let mut imports = Vec::new();
        for child in named_children(root) {
            match child.kind() {
                "package_declaration" => {
                    package = named_children(child)
                        .into_iter()
                        .find(|part| matches!(part.kind(), "scoped_identifier" | "identifier"))
                        .map(|part| text(part, source).to_string())
                        .unwrap_or_default();
                }
                "import_declaration" => {
                    let written = text(child, source);
                    let body = written
                        .trim_start_matches("import")
                        .trim()
                        .trim_end_matches(';')
                        .trim();
                    // Static imports bring in members, not types.
                    if body.starts_with("static ") {
                        continue;
                    }
                    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                    match body.strip_suffix(".*") {
                        Some(package) => imports.push(Import {
                            path: package.to_string(),
                            on_demand: true,
                        }),
                        None => imports.push(Import {
                            path: body,
                            on_demand: false,
                        }),
                    }
                }
                _ => {}
            }
        }
        (package, imports)
    }

    fn type_kind(kind: &str) -> Option<Kind> {
        match kind {
            "class_declaration" => Some(Kind::Class),
            "interface_declaration" | "annotation_type_declaration" => Some(Kind::Interface),
            "enum_declaration" => Some(Kind::Enum),
            "record_declaration" => Some(Kind::Record),
            _ => None,
        }
    }

    /// The declarations directly in a type body, including an enum's.
    fn members(body: Node<'_>) -> Vec<Node<'_>> {
        let mut found = Vec::new();
        for child in named_children(body) {
            if child.kind() == "enum_body_declarations" {
                found.extend(named_children(child));
            } else {
                found.push(child);
            }
        }
        found
    }

    fn method_facts(body: Node<'_>, source: &str, interface: bool) -> Vec<MethodFacts> {
        members(body)
            .into_iter()
            .filter(|member| member.kind() == "method_declaration")
            .filter_map(|method| {
                let name = text(method.child_by_field_name("name")?, source).to_string();
                let parameters = named_children(method.child_by_field_name("parameters")?);
                // Varargs and receiver parameters change how a call binds.
                if parameters
                    .iter()
                    .any(|parameter| parameter.kind() != "formal_parameter")
                {
                    return Some(MethodFacts {
                        name,
                        parameter_types: Vec::new(),
                        type_variables: Vec::new(),
                        arity: usize::MAX,
                        start: method.start_byte(),
                        end: method.end_byte(),
                        has_body: false,
                        is_static: false,
                        is_default: false,
                    });
                }
                let words = modifiers(method, source);
                let has_word = |word: &str| words.iter().any(|candidate| candidate == word);
                let has_body = method.child_by_field_name("body").is_some()
                    && !has_word("native")
                    && !has_word("abstract");
                Some(MethodFacts {
                    name,
                    parameter_types: parameters
                        .iter()
                        .map(|parameter| {
                            parameter
                                .child_by_field_name("type")
                                .map(|written| text(written, source).to_string())
                                .unwrap_or_default()
                        })
                        .collect(),
                    type_variables: type_variables(method, source),
                    arity: parameters.len(),
                    start: method.start_byte(),
                    end: method.end_byte(),
                    has_body,
                    is_static: has_word("static"),
                    is_default: interface && has_word("default"),
                })
            })
            .collect()
    }

    fn written_supertypes(declaration: Node<'_>, source: &str) -> (Option<String>, Vec<String>) {
        let list = |node: Node<'_>| -> Vec<String> {
            let mut names = Vec::new();
            let mut stack = vec![node];
            while let Some(current) = stack.pop() {
                if current.kind() == "type_list" {
                    names.extend(
                        named_children(current)
                            .into_iter()
                            .map(|item| text(item, source).to_string()),
                    );
                } else {
                    stack.extend(named_children(current));
                }
            }
            names
        };
        let superclass = declaration
            .child_by_field_name("superclass")
            .and_then(|node| named_children(node).into_iter().next())
            .map(|node| text(node, source).to_string());
        let mut interfaces = Vec::new();
        if let Some(node) = declaration.child_by_field_name("interfaces") {
            interfaces.extend(list(node));
        }
        for child in named_children(declaration) {
            if child.kind() == "extends_interfaces" {
                interfaces.extend(list(child));
            }
        }
        (superclass, interfaces)
    }

    fn raw_file(path: &Path) -> Option<RawFile> {
        let source = crate::fs_utils::read_text_file(path, MAX_FILE_BYTES)?;
        let tree = parse(&source)?;
        let root = tree.root_node();
        let (package, imports) = package_and_imports(root, &source);
        let mut raw = RawFile {
            path: path.to_path_buf(),
            package: package.clone(),
            imports,
            types: Vec::new(),
            damaged: root.has_error(),
            lambdas: Vec::new(),
            proxies: false,
        };
        // (node, enclosing named types innermost first, inside a method body)
        let mut stack: Vec<(Node<'_>, Vec<String>, bool)> = vec![(root, Vec::new(), false)];
        while let Some((node, enclosing, local)) = stack.pop() {
            let kind = node.kind();
            match kind {
                "lambda_expression" | "method_reference" => raw.lambdas.push(LambdaFacts {
                    file: 0,
                    arity: lambda_arity(node),
                    context: lambda_context(node, &source, &enclosing),
                }),
                "method_invocation"
                    if node
                        .child_by_field_name("name")
                        .is_some_and(|name| text(name, &source) == "newProxyInstance") =>
                {
                    raw.proxies = true
                }
                _ => {}
            }
            let mut inner = enclosing.clone();
            let mut inner_local = local
                || matches!(
                    kind,
                    "method_declaration"
                        | "constructor_declaration"
                        | "compact_constructor_declaration"
                        | "lambda_expression"
                        | "static_initializer"
                )
                || (kind == "block"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "class_body"));
            if let Some(type_kind) = type_kind(kind) {
                let name = node
                    .child_by_field_name("name")
                    .map(|name| text(name, &source).to_string())
                    .unwrap_or_default();
                let fqn = (!local).then(|| match enclosing.first() {
                    Some(outer) => format!("{outer}.{name}"),
                    None if package.is_empty() => name.clone(),
                    None => format!("{package}.{name}"),
                });
                let words = modifiers(node, &source);
                let (written_superclass, written_interfaces) = written_supertypes(node, &source);
                let methods = node
                    .child_by_field_name("body")
                    .map(|body| method_facts(body, &source, type_kind == Kind::Interface))
                    .unwrap_or_default();
                raw.types.push(TypeFacts {
                    fqn: fqn.clone(),
                    file: 0,
                    kind: type_kind,
                    is_abstract: words.iter().any(|word| word == "abstract"),
                    enclosing: enclosing.clone(),
                    written_superclass,
                    written_interfaces,
                    fixed_super: None,
                    superclass: None,
                    interfaces: Vec::new(),
                    methods,
                });
                match fqn {
                    Some(fqn) => inner.insert(0, fqn),
                    None => inner_local = true,
                }
            } else if kind == "object_creation_expression" {
                let body = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "class_body");
                if let (Some(body), Some(created)) = (body, node.child_by_field_name("type")) {
                    raw.types.push(TypeFacts {
                        fqn: None,
                        file: 0,
                        kind: Kind::Anonymous,
                        is_abstract: false,
                        enclosing: enclosing.clone(),
                        written_superclass: Some(text(created, &source).to_string()),
                        written_interfaces: Vec::new(),
                        fixed_super: None,
                        superclass: None,
                        interfaces: Vec::new(),
                        methods: method_facts(body, &source, false),
                    });
                    inner_local = true;
                }
            } else if kind == "enum_constant" {
                let body = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "class_body");
                if let Some(body) = body {
                    raw.types.push(TypeFacts {
                        fqn: None,
                        file: 0,
                        kind: Kind::Anonymous,
                        is_abstract: false,
                        enclosing: enclosing.clone(),
                        written_superclass: None,
                        written_interfaces: Vec::new(),
                        // A local enum has no name to point at.
                        fixed_super: (!local).then(|| enclosing.first().cloned()).flatten(),
                        superclass: None,
                        interfaces: Vec::new(),
                        methods: method_facts(body, &source, false),
                    });
                    inner_local = true;
                }
            }
            for child in named_children(node) {
                stack.push((child, inner.clone(), inner_local));
            }
        }
        Some(raw)
    }

    impl JavaProject {
        /// Index every `.java` file among the paths the scan collected.
        pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
            let mut project = Self::default();
            let mut lambdas = Vec::new();
            let mut selected = Vec::new();
            let mut total = 0u64;
            for path in paths {
                if path.extension().is_none_or(|extension| extension != "java") {
                    continue;
                }
                let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
                if size > MAX_FILE_BYTES {
                    // A type in an unindexed file could be a subtype.
                    project.complete = false;
                    continue;
                }
                total = total.saturating_add(size);
                selected.push(path.to_path_buf());
                if selected.len() > MAX_FILES || total > MAX_TOTAL_BYTES {
                    return Self {
                        complete: false,
                        ..Self::default()
                    };
                }
            }
            if !project.complete {
                return project;
            }
            let raws: Vec<Option<RawFile>> =
                selected.par_iter().map(|path| raw_file(path)).collect();
            for raw in raws {
                let Some(raw) = raw else {
                    project.complete = false;
                    continue;
                };
                if raw.damaged {
                    project.complete = false;
                }
                project.proxies |= raw.proxies;
                let file = project.files.len();
                lambdas.extend(raw.lambdas.into_iter().map(|mut facts| {
                    facts.file = file;
                    facts
                }));
                project.files.push(FileFacts {
                    path: raw.path,
                    package: raw.package,
                    imports: raw.imports,
                });
                for mut facts in raw.types {
                    facts.file = file;
                    if let Some(fqn) = &facts.fqn {
                        // Two declarations of one name: neither can be trusted.
                        if project
                            .by_fqn
                            .insert(fqn.clone(), project.types.len())
                            .is_some()
                        {
                            project.complete = false;
                        }
                    }
                    project.types.push(facts);
                }
            }
            project.resolve_supertypes();
            let interfaces: HashSet<&str> = project
                .types
                .iter()
                .filter(|facts| facts.kind == Kind::Interface)
                .filter_map(|facts| facts.fqn.as_deref())
                .map(|fqn| fqn.rsplit('.').next().unwrap_or(fqn))
                .collect();
            let mut methods: HashMap<&str, Vec<&MethodFacts>> = HashMap::new();
            for facts in &project.types {
                for method in &facts.methods {
                    methods
                        .entry(method.name.as_str())
                        .or_default()
                        .push(method);
                }
            }
            let possible: Vec<Possible> = lambdas
                .iter()
                .filter_map(|facts| project.possible(facts, &interfaces, &methods))
                .collect();
            project.lambdas = possible;
            project.cache = (0..project.files.len()).map(|_| OnceLock::new()).collect();
            project
        }

        /// Could this lambda implement a project interface, and which?
        /// `None` when its context rules that out.
        fn possible(
            &self,
            facts: &LambdaFacts,
            interfaces: &HashSet<&str>,
            methods: &HashMap<&str, Vec<&MethodFacts>>,
        ) -> Option<Possible> {
            let interface_named = |written: &str| -> bool {
                let Some(name) = type_name(written) else {
                    // An array, `var` or something unreadable: assume the worst.
                    return true;
                };
                interfaces.contains(name.rsplit('.').next().unwrap_or(&name))
            };
            let file = &self.files[facts.file];
            match &facts.context {
                LambdaContext::Unknown => Some((facts.arity, None)),
                LambdaContext::Declared {
                    written,
                    shadowed,
                    enclosing,
                } => {
                    if *shadowed {
                        return Some((facts.arity, None));
                    }
                    // Converted to a library type, it implements that type.
                    interface_named(written).then(|| {
                        (
                            facts.arity,
                            self.resolve_in(written, &file.package, &file.imports, enclosing),
                        )
                    })
                }
                LambdaContext::Argument {
                    method,
                    arity,
                    position,
                } => {
                    let candidates: Vec<&MethodFacts> = methods
                        .get(method.as_str())
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|candidate| {
                            candidate.name == *method
                                && (candidate.arity == *arity || candidate.arity == usize::MAX)
                        })
                        .collect();
                    if candidates.is_empty() {
                        // A library method. Those named here take a fixed JDK
                        // functional interface; any other might be generic.
                        return (!JDK_FUNCTIONAL_PARAMETERS.contains(&method.as_str()))
                            .then_some((facts.arity, None));
                    }
                    for candidate in candidates {
                        let Some(written) = candidate.parameter_types.get(*position) else {
                            return Some((facts.arity, None));
                        };
                        let first = written.split(['<', '[', '.']).next().unwrap_or("").trim();
                        if candidate
                            .type_variables
                            .iter()
                            .any(|variable| variable == first)
                            || interface_named(written)
                        {
                            return Some((facts.arity, None));
                        }
                    }
                    None
                }
            }
        }

        fn resolve_supertypes(&mut self) {
            let mut subtypes = vec![Vec::new(); self.types.len()];
            for index in 0..self.types.len() {
                let facts = &self.types[index];
                let file = &self.files[facts.file];
                let resolve = |written: &str| match self.resolve_in(
                    written,
                    &file.package,
                    &file.imports,
                    &facts.enclosing,
                ) {
                    Some(found) => Super::Project(found),
                    None => Super::Library,
                };
                let superclass = match (&facts.fixed_super, &facts.written_superclass) {
                    (Some(fqn), _) => Some(
                        self.by_fqn
                            .get(fqn)
                            .map_or(Super::Library, |&found| Super::Project(found)),
                    ),
                    (None, Some(written)) => Some(resolve(written)),
                    (None, None) => None,
                };
                let mut interfaces: Vec<Super> = facts
                    .written_interfaces
                    .iter()
                    .map(|written| resolve(written))
                    .collect();
                // `new Iface() { … }` implements rather than extends.
                let (superclass, interfaces) = match superclass {
                    Some(Super::Project(found))
                        if facts.kind == Kind::Anonymous
                            && self.types[found].kind == Kind::Interface =>
                    {
                        interfaces.push(Super::Project(found));
                        (None, interfaces)
                    }
                    other => (other, interfaces),
                };
                for parent in superclass.iter().chain(&interfaces) {
                    if let Super::Project(parent) = parent {
                        subtypes[*parent].push(index);
                    }
                }
                let facts = &mut self.types[index];
                facts.superclass = superclass;
                facts.interfaces = interfaces;
            }
            self.subtypes = subtypes;
        }

        /// The project type a name written in some file refers to, or `None`
        /// when it is not a project type or cannot be decided.
        fn resolve_in(
            &self,
            written: &str,
            package: &str,
            imports: &[Import],
            enclosing: &[String],
        ) -> Option<usize> {
            let name = type_name(written)?;
            if let Some(&found) = self.by_fqn.get(&name) {
                if name.contains('.') {
                    return Some(found);
                }
            }
            let (first, rest) = match name.split_once('.') {
                Some((first, rest)) => (first, Some(rest)),
                None => (name.as_str(), None),
            };
            let with_rest = |base: &str| match rest {
                Some(rest) => format!("{base}.{rest}"),
                None => base.to_string(),
            };
            // A member type of an enclosing type.
            for outer in enclosing {
                if let Some(&found) = self.by_fqn.get(&with_rest(&format!("{outer}.{first}"))) {
                    return Some(found);
                }
            }
            // A single-type import names exactly one type, inside or outside.
            if let Some(import) = imports
                .iter()
                .find(|import| !import.on_demand && import.path.rsplit('.').next() == Some(first))
            {
                return self.by_fqn.get(&with_rest(&import.path)).copied();
            }
            let in_package = if package.is_empty() {
                first.to_string()
            } else {
                format!("{package}.{first}")
            };
            if let Some(&found) = self.by_fqn.get(&with_rest(&in_package)) {
                return Some(found);
            }
            let mut matches =
                imports
                    .iter()
                    .filter(|import| import.on_demand)
                    .filter_map(|import| {
                        self.by_fqn
                            .get(&with_rest(&format!("{}.{first}", import.path)))
                            .copied()
                    });
            match (matches.next(), matches.next()) {
                (Some(found), None) => Some(found),
                _ => None,
            }
        }

        /// The method `name`/`arity` that an instance of exactly `class` runs.
        fn lookup(&self, class: usize, name: &str, arity: usize) -> Option<MethodRef> {
            let mut current = class;
            for _ in 0..MAX_CHAIN {
                let facts = &self.types[current];
                let mut declared = facts
                    .methods
                    .iter()
                    .filter(|method| method.name == name && method.arity == arity);
                match (declared.next(), declared.next()) {
                    // An overload with the same arity is not told apart by type.
                    (Some(_), Some(_)) => return None,
                    (Some(method), None) => {
                        return (method.has_body && !method.is_static)
                            .then(|| self.method_ref(facts.file, method));
                    }
                    (None, _) => {}
                }
                // An overload with a different arity hides nothing, but a
                // varargs declaration of that name could take this call.
                if facts
                    .methods
                    .iter()
                    .any(|method| method.name == name && method.arity == usize::MAX)
                {
                    return None;
                }
                match facts.superclass {
                    Some(Super::Project(parent)) => current = parent,
                    // A library superclass, `Object`, `Enum` or `Record` may
                    // supply it; an interface default method might too.
                    _ => return None,
                }
            }
            None
        }

        fn method_ref(&self, file: usize, method: &MethodFacts) -> MethodRef {
            MethodRef {
                file,
                start: method.start,
                end: method.end,
                name: method.name.clone(),
                arity: method.arity,
            }
        }

        /// Every implementation an instance whose declared type is `declared`
        /// can run, or `None` when that set cannot be closed.
        fn dispatch(&self, declared: usize, name: &str, arity: usize) -> Option<Vec<MethodRef>> {
            let mut cone = BTreeSet::new();
            let mut pending = vec![declared];
            while let Some(current) = pending.pop() {
                if cone.insert(current) {
                    pending.extend(self.subtypes[current].iter().copied());
                }
            }
            let mut targets = BTreeSet::new();
            for &member in &cone {
                let facts = &self.types[member];
                if facts.kind == Kind::Interface {
                    if self.proxies {
                        return None;
                    }
                    if self.lambda_implementable(member)
                        && self.lambdas.iter().any(|(lambda_arity, target)| {
                            lambda_arity.is_none_or(|lambda_arity| lambda_arity == arity)
                                && target.is_none_or(|target| cone.contains(&target))
                        })
                    {
                        return None;
                    }
                    // A default method is an implementation lookup skips.
                    if facts.methods.iter().any(|method| method.is_default) {
                        return None;
                    }
                    continue;
                }
                if facts.kind == Kind::Class && facts.is_abstract {
                    continue;
                }
                targets.insert(self.lookup(member, name, arity)?);
            }
            (!targets.is_empty()).then(|| targets.into_iter().collect())
        }

        /// Could a lambda implement this interface? True unless it, with the
        /// interfaces it extends, has two or more abstract methods.
        fn lambda_implementable(&self, interface: usize) -> bool {
            let mut abstract_methods = 0usize;
            let mut pending = vec![interface];
            let mut seen = BTreeSet::new();
            while let Some(current) = pending.pop() {
                if !seen.insert(current) {
                    continue;
                }
                let facts = &self.types[current];
                abstract_methods += facts
                    .methods
                    .iter()
                    .filter(|method| !method.has_body && !method.is_static)
                    .filter(|method| {
                        !matches!(
                            (method.name.as_str(), method.arity),
                            ("equals", 1) | ("hashCode", 0) | ("toString", 0)
                        )
                    })
                    .count();
                for parent in &facts.interfaces {
                    match parent {
                        Super::Project(parent) => pending.push(*parent),
                        Super::Library => return true,
                    }
                }
            }
            abstract_methods < 2
        }

        fn static_method(&self, class: usize, name: &str, arity: usize) -> Option<MethodRef> {
            let facts = &self.types[class];
            let mut declared = facts.methods.iter().filter(|method| {
                method.name == name && (method.arity == arity || method.arity == usize::MAX)
            });
            match (declared.next(), declared.next()) {
                (Some(method), None) if method.is_static && method.has_body => {
                    Some(self.method_ref(facts.file, method))
                }
                _ => None,
            }
        }

        /// The methods `call` (a `method_invocation` in `source`) can reach in
        /// other files, or `None` when that is not decided.
        pub fn callees(&self, call: Node<'_>, source: &str) -> Option<Vec<MethodRef>> {
            if !self.complete || self.types.is_empty() || call.kind() != "method_invocation" {
                return None;
            }
            let name = text(call.child_by_field_name("name")?, source);
            let arity = named_children(call.child_by_field_name("arguments")?).len();
            let object = call.child_by_field_name("object")?;
            let mut root = call;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            let (package, imports) = package_and_imports(root, source);
            let enclosing = enclosing_types(call, source, &package);
            let resolve = |written: &str| {
                if shadowed_by_type_parameter(call, source, written) {
                    return None;
                }
                self.resolve_in(written, &package, &imports, &enclosing)
            };
            match object.kind() {
                "object_creation_expression" => {
                    if named_children(object)
                        .iter()
                        .any(|child| child.kind() == "class_body")
                    {
                        return None;
                    }
                    let class = resolve(text(object.child_by_field_name("type")?, source))?;
                    self.exact(class, name, arity)
                }
                "identifier" => {
                    let variable = text(object, source);
                    match declaration(call, source, variable) {
                        Declaration::Typed { written, exact } => match exact {
                            Some(created) => self.exact(resolve(&created)?, name, arity),
                            None => self.dispatch(resolve(&written)?, name, arity),
                        },
                        Declaration::Untyped => None,
                        // Not a variable: a type, if it is written like one.
                        Declaration::Missing => {
                            let class = resolve(variable)?;
                            self.static_method(class, name, arity)
                                .map(|found| vec![found])
                        }
                    }
                }
                "field_access" => {
                    let written = text(object, source);
                    if let Some(field) = written.strip_prefix("this.") {
                        return match field_declaration(call, source, field)? {
                            Declaration::Typed { written, .. } => {
                                self.dispatch(resolve(&written)?, name, arity)
                            }
                            _ => None,
                        };
                    }
                    // `org.example.Utils.helper(…)`; a field chain is not followed.
                    let class = *self.by_fqn.get(&type_name(written)?)?;
                    self.static_method(class, name, arity)
                        .map(|found| vec![found])
                }
                _ => None,
            }
        }

        fn exact(&self, class: usize, name: &str, arity: usize) -> Option<Vec<MethodRef>> {
            let facts = &self.types[class];
            let concrete = match facts.kind {
                Kind::Class => !facts.is_abstract,
                Kind::Record => true,
                _ => false,
            };
            concrete
                .then(|| self.lookup(class, name, arity))
                .flatten()
                .map(|found| vec![found])
        }

        /// Run `visit` on the declaration `method` names, parsed from its file.
        pub fn with_method<R>(
            &self,
            method: &MethodRef,
            visit: impl FnOnce(Node<'_>, &str) -> R,
        ) -> Option<R> {
            let parsed = self.parsed(method.file)?;
            let root = parsed.tree.root_node();
            let mut node = root.descendant_for_byte_range(method.start, method.end)?;
            while node.kind() != "method_declaration"
                || node.byte_range() != (method.start..method.end)
            {
                node = node.parent()?;
            }
            // The file may have changed since it was indexed.
            let name = node.child_by_field_name("name")?;
            let parameters = named_children(node.child_by_field_name("parameters")?).len();
            if text(name, &parsed.source) != method.name || parameters != method.arity {
                return None;
            }
            Some(visit(node, &parsed.source))
        }

        fn parsed(&self, file: usize) -> Option<Arc<ParsedFile>> {
            let slot = self.cache.get(file)?;
            if let Some(parsed) = slot.get() {
                return parsed.clone();
            }
            let parsed = crate::fs_utils::read_text_file(&self.files[file].path, MAX_FILE_BYTES)
                .and_then(|source| {
                    let tree = parse(&source)?;
                    (!tree.root_node().has_error()).then(|| Arc::new(ParsedFile { source, tree }))
                });
            if self.cached.fetch_add(1, Ordering::Relaxed) < MAX_CACHED_FILES {
                let _ = slot.set(parsed.clone());
            }
            parsed
        }
    }

    /// JDK methods whose functional parameter has a fixed JDK interface type
    /// (`Consumer`, `Predicate`, `Function`, `Runnable`, …), so a lambda
    /// passed to one implements that, never a project interface.
    const JDK_FUNCTIONAL_PARAMETERS: &[&str] = &[
        "allMatch",
        "anyMatch",
        "comparing",
        "comparingDouble",
        "comparingInt",
        "comparingLong",
        "compute",
        "computeIfAbsent",
        "computeIfPresent",
        "dropWhile",
        "filter",
        "flatMap",
        "forEach",
        "forEachOrdered",
        "groupingBy",
        "ifPresent",
        "ifPresentOrElse",
        "map",
        "mapToDouble",
        "mapToInt",
        "mapToLong",
        "mapToObj",
        "merge",
        "noneMatch",
        "orElseGet",
        "orElseThrow",
        "partitioningBy",
        "peek",
        "removeIf",
        "replaceAll",
        "takeWhile",
        "thenAccept",
        "thenApply",
        "thenComparing",
        "thenRun",
        "toMap",
    ];

    fn lambda_arity(node: Node<'_>) -> Option<usize> {
        if node.kind() != "lambda_expression" {
            return None;
        }
        let parameters = node.child_by_field_name("parameters")?;
        Some(match parameters.kind() {
            "identifier" => 1,
            _ => named_children(parameters).len(),
        })
    }

    /// What a lambda or method reference at `node` is converted to.
    fn lambda_context(node: Node<'_>, source: &str, enclosing: &[String]) -> LambdaContext {
        let mut child = node;
        let mut parent = node.parent();
        while let Some(current) = parent.filter(|p| p.kind() == "parenthesized_expression") {
            child = current;
            parent = current.parent();
        }
        let Some(parent) = parent else {
            return LambdaContext::Unknown;
        };
        let declared = |written: Node<'_>| {
            let written = text(written, source).to_string();
            LambdaContext::Declared {
                shadowed: shadowed_by_type_parameter(node, source, &written),
                written,
                enclosing: enclosing.to_vec(),
            }
        };
        match parent.kind() {
            "variable_declarator" if parent.child_by_field_name("value") == Some(child) => parent
                .parent()
                .and_then(|declaration| declaration.child_by_field_name("type"))
                .filter(|written| text(*written, source) != "var")
                .map_or(LambdaContext::Unknown, declared),
            "assignment_expression" if parent.child_by_field_name("right") == Some(child) => {
                let Some(left) = parent.child_by_field_name("left") else {
                    return LambdaContext::Unknown;
                };
                let written_left = text(left, source);
                let found = if left.kind() == "identifier" {
                    Some(declaration(node, source, written_left))
                } else if let Some(field) = written_left.strip_prefix("this.") {
                    field_declaration(node, source, field)
                } else {
                    None
                };
                match found {
                    Some(Declaration::Typed { written, .. }) => LambdaContext::Declared {
                        shadowed: shadowed_by_type_parameter(node, source, &written),
                        written,
                        enclosing: enclosing.to_vec(),
                    },
                    _ => LambdaContext::Unknown,
                }
            }
            "return_statement" => {
                let mut current = parent.parent();
                while let Some(ancestor) = current {
                    match ancestor.kind() {
                        "lambda_expression" | "class_body" => return LambdaContext::Unknown,
                        "method_declaration" => {
                            return ancestor
                                .child_by_field_name("type")
                                .map_or(LambdaContext::Unknown, declared);
                        }
                        _ => current = ancestor.parent(),
                    }
                }
                LambdaContext::Unknown
            }
            "cast_expression" => parent
                .child_by_field_name("type")
                .map_or(LambdaContext::Unknown, declared),
            "argument_list" => {
                let Some(call) = parent
                    .parent()
                    .filter(|call| call.kind() == "method_invocation")
                else {
                    return LambdaContext::Unknown;
                };
                let arguments = named_children(parent);
                let (Some(name), Some(position)) = (
                    call.child_by_field_name("name"),
                    arguments.iter().position(|argument| *argument == child),
                ) else {
                    return LambdaContext::Unknown;
                };
                LambdaContext::Argument {
                    method: text(name, source).to_string(),
                    arity: arguments.len(),
                    position,
                }
            }
            _ => LambdaContext::Unknown,
        }
    }

    /// The type parameters in scope at a declaration: its own and those of
    /// every declaration around it.
    fn type_variables(declaration: Node<'_>, source: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut current = Some(declaration);
        while let Some(node) = current {
            for child in named_children(node) {
                if child.kind() == "type_parameters" {
                    for parameter in named_children(child) {
                        if let Some(name) = named_children(parameter).into_iter().find(|part| {
                            part.kind() == "type_identifier" || part.kind() == "identifier"
                        }) {
                            found.push(text(name, source).to_string());
                        }
                    }
                }
            }
            current = node.parent();
        }
        found
    }

    /// Is this type declaration a member of a named type or of the file,
    /// rather than local to a block or inside an anonymous class?
    fn is_member(declaration: Node<'_>) -> bool {
        let Some(parent) = declaration.parent() else {
            return false;
        };
        match parent.kind() {
            "program" => true,
            "class_body" | "interface_body" | "annotation_type_body" | "enum_body" => parent
                .parent()
                .is_some_and(|owner| type_kind(owner.kind()).is_some()),
            "enum_body_declarations" => parent
                .parent()
                .and_then(|body| body.parent())
                .is_some_and(|owner| owner.kind() == "enum_declaration"),
            _ => false,
        }
    }

    /// The named types around `node`, innermost first, as fully qualified
    /// names. Qualification stops at a local or anonymous class.
    fn enclosing_types(node: Node<'_>, source: &str, package: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut current = node.parent();
        while let Some(ancestor) = current {
            if type_kind(ancestor.kind()).is_some() {
                if let Some(name) = ancestor.child_by_field_name("name") {
                    chain.push((text(name, source).to_string(), is_member(ancestor)));
                }
            }
            current = ancestor.parent();
        }
        let mut qualified = Vec::new();
        let mut prefix = package.to_string();
        for (name, member) in chain.iter().rev() {
            if !member {
                break;
            }
            prefix = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            qualified.push(prefix.clone());
        }
        qualified.reverse();
        qualified
    }

    /// Is `written` a type parameter in scope at `node`?
    fn shadowed_by_type_parameter(node: Node<'_>, source: &str, written: &str) -> bool {
        let first = written.split(['.', '<']).next().unwrap_or(written).trim();
        let mut current = node.parent();
        while let Some(ancestor) = current {
            for child in named_children(ancestor) {
                if child.kind() == "type_parameters"
                    && named_children(child).into_iter().any(|parameter| {
                        named_children(parameter)
                            .into_iter()
                            .find(|part| {
                                part.kind() == "type_identifier" || part.kind() == "identifier"
                            })
                            .is_some_and(|name| text(name, source) == first)
                    })
                {
                    return true;
                }
            }
            current = ancestor.parent();
        }
        false
    }

    enum Declaration {
        /// Declared with this type. `exact` is the class every value it can
        /// hold was constructed as, when that is the only assignment.
        Typed {
            written: String,
            exact: Option<String>,
        },
        /// Declared without a type to read: a lambda parameter, `var`.
        Untyped,
        /// Not declared as a variable in scope.
        Missing,
    }

    /// How the variable `name` used at `at` is declared.
    fn declaration(at: Node<'_>, source: &str, name: &str) -> Declaration {
        let mut current = at.parent();
        let mut function = None;
        while let Some(ancestor) = current {
            match ancestor.kind() {
                "lambda_expression" => {
                    if let Some(parameters) = ancestor.child_by_field_name("parameters") {
                        let mut stack = vec![parameters];
                        while let Some(node) = stack.pop() {
                            if node.kind() == "identifier" && text(node, source) == name {
                                return match node
                                    .parent()
                                    .filter(|parent| parent.kind() == "formal_parameter")
                                {
                                    Some(parameter) => typed(parameter, source, None),
                                    None => Declaration::Untyped,
                                };
                            }
                            stack.extend(named_children(node));
                        }
                    }
                }
                "method_declaration" | "constructor_declaration" => {
                    function = Some(ancestor);
                    break;
                }
                _ => {}
            }
            current = ancestor.parent();
        }
        let Some(function) = function else {
            return Declaration::Missing;
        };
        // Java forbids redeclaring a name inside one method's nested scopes,
        // except in sibling scopes: two declarations with different types
        // there are not resolved.
        let mut found: Vec<Declaration> = Vec::new();
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "formal_parameter" | "catch_formal_parameter" | "resource"
                    if node
                        .child_by_field_name("name")
                        .or_else(|| {
                            named_children(node)
                                .into_iter()
                                .find(|c| c.kind() == "identifier")
                        })
                        .is_some_and(|declared| text(declared, source) == name) =>
                {
                    found.push(typed(node, source, None));
                }
                "spread_parameter" if text(node, source).ends_with(name) => {
                    return Declaration::Untyped;
                }
                "enhanced_for_statement"
                    if node
                        .child_by_field_name("name")
                        .is_some_and(|declared| text(declared, source) == name) =>
                {
                    found.push(typed(node, source, None));
                }
                "local_variable_declaration" => {
                    for declarator in named_children(node) {
                        if declarator.kind() == "variable_declarator"
                            && declarator
                                .child_by_field_name("name")
                                .is_some_and(|declared| text(declared, source) == name)
                        {
                            let created = declarator
                                .child_by_field_name("value")
                                .and_then(|value| constructed(value, source))
                                .filter(|_| !assigned(function, source, name));
                            found.push(typed(node, source, created));
                        }
                    }
                }
                // A nested class or lambda declares its own names.
                "class_body" | "lambda_expression" => continue,
                _ => {}
            }
            stack.extend(named_children(node));
        }
        match found.len() {
            // An inherited field could also carry the name. Types are written
            // in UpperCamelCase and variables are not, so only a capitalized
            // name is read as a type.
            0 => field_declaration(at, source, name).unwrap_or_else(|| {
                if name.chars().next().is_some_and(char::is_uppercase) {
                    Declaration::Missing
                } else {
                    Declaration::Untyped
                }
            }),
            1 => found.pop().unwrap_or(Declaration::Missing),
            _ => Declaration::Untyped,
        }
    }

    fn typed(declaration: Node<'_>, source: &str, exact: Option<String>) -> Declaration {
        match declaration.child_by_field_name("type") {
            Some(written) if text(written, source) != "var" => Declaration::Typed {
                written: text(written, source).to_string(),
                exact,
            },
            _ => Declaration::Untyped,
        }
    }

    /// `new C(…)` with no body: the class constructed.
    fn constructed(value: Node<'_>, source: &str) -> Option<String> {
        (value.kind() == "object_creation_expression"
            && !named_children(value)
                .iter()
                .any(|child| child.kind() == "class_body"))
        .then(|| value.child_by_field_name("type"))
        .flatten()
        .map(|created| text(created, source).to_string())
    }

    /// Is `name` assigned anywhere in `function` after its declaration?
    fn assigned(function: Node<'_>, source: &str, name: &str) -> bool {
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            if node.kind() == "assignment_expression"
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| text(left, source) == name)
            {
                return true;
            }
            stack.extend(named_children(node));
        }
        false
    }

    /// The field `name` of a class enclosing `at`, innermost first. A field
    /// assigned outside its declaration is never treated as exact.
    fn field_declaration(at: Node<'_>, source: &str, name: &str) -> Option<Declaration> {
        let mut current = at.parent();
        while let Some(ancestor) = current {
            if ancestor.kind() == "class_body" {
                for member in members(ancestor) {
                    if member.kind() != "field_declaration" {
                        continue;
                    }
                    for declarator in named_children(member) {
                        if declarator.kind() == "variable_declarator"
                            && declarator
                                .child_by_field_name("name")
                                .is_some_and(|declared| text(declared, source) == name)
                        {
                            return Some(typed(member, source, None));
                        }
                    }
                }
                // An inherited field could be declared anywhere above.
                let declaring = ancestor.parent()?;
                if declaring.child_by_field_name("superclass").is_some() {
                    return None;
                }
            }
            current = ancestor.parent();
        }
        None
    }
}

#[cfg(all(test, feature = "grammar-java"))]
mod tests {
    use crate::scanners::config_values::ProjectConfig;
    use crate::scanners::scan_file_in_project;

    /// The servlet every project here is scanned through: `bar` is
    /// `expression`, and it reaches a query.
    fn servlet(imports: &str, expression: &str) -> String {
        format!(
            "package app.web;\n{imports}\nclass Servlet {{\n  void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {{\n    String param = request.getParameter(\"q\");\n    String bar = {expression};\n    String sql = \"SELECT * FROM t WHERE c = '\" + bar + \"'\";\n    statement.execute(sql);\n  }}\n}}\n"
        )
    }

    /// Does the query finding survive in the servlet, scanned with every file
    /// of the project indexed?
    fn reported(servlet: &str, others: &[(&str, &str)]) -> bool {
        let directory = tempfile::tempdir().expect("temporary project");
        let mut paths = Vec::new();
        for (name, source) in std::iter::once(&("app/web/Servlet.java", servlet)).chain(others) {
            let path = directory.path().join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("directories");
            std::fs::write(&path, source).expect("fixture");
            paths.push(path);
        }
        let config = ProjectConfig::from_paths(paths.iter().map(|path| path.as_path()));
        scan_file_in_project(&paths[0], "app/web/Servlet.java", 64, false, true, &config)
            .findings
            .iter()
            .any(|finding| finding.rule_id == "java-sql-concat")
    }

    const VALUES: (&str, &str) = (
        "app/util/Values.java",
        "package app.util;\npublic class Values {\n  public static String fixed(String key) { return \"bar\"; }\n  public static String same(String value) { return value; }\n}\n",
    );

    #[test]
    fn a_static_helper_is_read_with_the_callers_arguments() {
        let import = "import app.util.Values;";
        assert!(!reported(
            &servlet(import, "Values.fixed(param)"),
            &[VALUES]
        ));
        assert!(reported(&servlet(import, "Values.same(param)"), &[VALUES]));
        assert!(!reported(&servlet(import, "Values.same(\"x\")"), &[VALUES]));
        // Fully qualified, with no import.
        assert!(!reported(
            &servlet("", "app.util.Values.fixed(param)"),
            &[VALUES]
        ));
        // Without the helper's file nothing is known, and the finding stands.
        assert!(reported(&servlet(import, "Values.fixed(param)"), &[]));
    }

    const REQUEST: (&str, &str) = (
        "app/util/Request.java",
        "package app.util;\npublic class Request {\n  private final javax.servlet.http.HttpServletRequest request;\n  public Request(javax.servlet.http.HttpServletRequest request) { this.request = request; }\n  public String value(String key) { return \"bar\"; }\n  public String parameter(String key) { return request.getParameter(key); }\n}\n",
    );

    const SNEAKY: (&str, &str) = (
        "app/util/SneakyRequest.java",
        "package app.util;\npublic class SneakyRequest extends Request {\n  public SneakyRequest(javax.servlet.http.HttpServletRequest request) { super(request); }\n  @Override public String value(String key) { return key; }\n}\n",
    );

    #[test]
    fn a_constructed_receiver_runs_that_class_and_a_declared_one_runs_every_override() {
        let import = "import app.util.*;";
        assert!(!reported(
            &servlet(import, "new Request(request).value(param)"),
            &[REQUEST, SNEAKY]
        ));
        assert!(reported(
            &servlet(import, "new Request(request).parameter(\"k\")"),
            &[REQUEST, SNEAKY]
        ));
        // Constructed as `Request`, so the override is never run.
        let held = servlet(import, "pick(request).value(param)").replace(
            "String bar = pick(request).value(param);",
            "Request held = new Request(request);\n    String bar = held.value(param);",
        );
        assert!(!reported(&held, &[REQUEST, SNEAKY]));
        // Assigned again: only the declared type is known, and the override
        // returns its argument.
        let reassigned = held.replace(
            "String bar = held.value(param);",
            "held = new SneakyRequest(request);\n    String bar = held.value(param);",
        );
        assert!(reported(&reassigned, &[REQUEST, SNEAKY]));
        assert!(!reported(&reassigned, &[REQUEST]));
    }

    const THING: (&str, &str) = (
        "app/util/Thing.java",
        "package app.util;\npublic interface Thing { String doSomething(String i); }\n",
    );
    const THING1: (&str, &str) = (
        "app/util/Thing1.java",
        "package app.util;\npublic class Thing1 implements Thing {\n  public String doSomething(String i) { String r = i; return r; }\n}\n",
    );
    const THING2: (&str, &str) = (
        "app/util/Thing2.java",
        "package app.util;\npublic class Thing2 implements Thing {\n  public String doSomething(String i) {\n    if (i == null) return \"\";\n    String r = new StringBuilder(i).toString();\n    return r;\n  }\n}\n",
    );
    const FACTORY: (&str, &str) = (
        "app/util/ThingFactory.java",
        "package app.util;\npublic class ThingFactory {\n  public static Thing create() throws Exception {\n    return (Thing) Class.forName(System.getProperty(\"thing\")).getConstructor().newInstance();\n  }\n}\n",
    );

    fn through_thing(argument: &str) -> String {
        servlet("", &format!("THING.doSomething({argument})")).replace(
            "String bar = THING",
            "app.util.Thing thing = app.util.ThingFactory.create();\n    String bar = thing",
        )
    }

    #[test]
    fn an_interface_call_runs_every_implementation_in_the_project() {
        let project = [THING, THING1, THING2, FACTORY];
        assert!(!reported(&through_thing("\"safe\""), &project));
        assert!(reported(&through_thing("param"), &project));
        // Nothing in the project implements it: a framework might.
        assert!(reported(&through_thing("\"safe\""), &[THING, FACTORY]));
        // One implementation that reads the request is enough.
        let anonymous = (
            "app/util/Holder.java",
            "package app.util;\nclass Holder {\n  static Thing make(final javax.servlet.http.HttpServletRequest request) {\n    return new Thing() { public String doSomething(String i) { return request.getParameter(i); } };\n  }\n}\n",
        );
        assert!(reported(
            &through_thing("\"safe\""),
            &[THING, THING1, THING2, FACTORY, anonymous]
        ));
    }

    #[test]
    fn a_lambda_that_could_implement_the_interface_stops_the_dispatch() {
        let base = [THING, THING1, THING2, FACTORY];
        let returned = (
            "app/util/Lambdas.java",
            "package app.util;\nclass Lambdas {\n  static Thing make(javax.servlet.http.HttpServletRequest request) { return i -> request.getParameter(i); }\n}\n",
        );
        let registered = (
            "app/util/Lambdas.java",
            "package app.util;\nclass Lambdas {\n  static void register(Thing thing) {}\n  static void wire(javax.servlet.http.HttpServletRequest request) { register(i -> request.getParameter(i)); }\n}\n",
        );
        let unrelated = (
            "app/util/Lambdas.java",
            "package app.util;\nclass Lambdas {\n  static void copy(java.util.List<String> names, java.util.List<String> out) { names.forEach(name -> out.add(name)); }\n  static void later(java.util.function.Consumer<String> sink) {}\n  static void wire() { later(value -> System.out.println(value)); }\n}\n",
        );
        for lambda in [returned, registered] {
            let project = [base[0], base[1], base[2], base[3], lambda];
            assert!(
                reported(&through_thing("\"safe\""), &project),
                "{}",
                lambda.1
            );
        }
        let project = [base[0], base[1], base[2], base[3], unrelated];
        assert!(!reported(&through_thing("\"safe\""), &project));
    }

    #[test]
    fn proxies_a_broken_file_or_a_library_supertype_stop_the_resolution() {
        let import = "import app.util.Values;";
        let proxy = (
            "app/util/Proxies.java",
            "package app.util;\nclass Proxies {\n  static Thing make(java.lang.reflect.InvocationHandler handler) {\n    return (Thing) java.lang.reflect.Proxy.newProxyInstance(Thing.class.getClassLoader(), new Class<?>[] {Thing.class}, handler);\n  }\n}\n",
        );
        assert!(reported(
            &through_thing("\"safe\""),
            &[THING, THING1, THING2, FACTORY, proxy]
        ));
        let broken = (
            "app/util/Broken.java",
            "package app.util;\nclass Broken { void f( { }\n",
        );
        assert!(reported(
            &servlet(import, "Values.fixed(param)"),
            &[VALUES, broken]
        ));
        let library = (
            "app/util/Listing.java",
            "package app.util;\npublic class Listing extends java.util.ArrayList<String> {}\n",
        );
        assert!(reported(
            &servlet("import app.util.Listing;", "new Listing().get(0)"),
            &[library]
        ));
    }

    #[test]
    fn the_import_decides_which_class_a_simple_name_means() {
        let fixed = ("app/a/Values.java", "package app.a;\npublic class Values { public static String value(String v) { return \"bar\"; } }\n");
        let echo = ("app/b/Values.java", "package app.b;\npublic class Values { public static String value(String v) { return v; } }\n");
        assert!(!reported(
            &servlet("import app.a.Values;", "Values.value(param)"),
            &[fixed, echo]
        ));
        assert!(reported(
            &servlet("import app.b.Values;", "Values.value(param)"),
            &[fixed, echo]
        ));
        // Two on-demand imports that both supply the name: undecided.
        assert!(reported(
            &servlet("import app.a.*;\nimport app.b.*;", "Values.value(\"x\")"),
            &[fixed, echo]
        ));
    }

    #[test]
    fn an_abstract_type_runs_every_concrete_subclass() {
        let shapes = (
            "app/util/Shape.java",
            "package app.util;\npublic abstract class Shape {\n  public abstract String name(String s);\n  public static Shape pick() { return null; }\n}\nclass Square extends Shape { public String name(String s) { return \"square\"; } }\nclass Echo extends Shape { public String name(String s) { return s; } }\n",
        );
        let call = |argument: &str| {
            servlet("import app.util.Shape;", &format!("SHAPE.name({argument})")).replace(
                "String bar = SHAPE",
                "Shape shape = Shape.pick();\n    String bar = shape",
            )
        };
        assert!(!reported(&call("\"x\""), &[shapes]));
        assert!(reported(&call("param"), &[shapes]));
    }
}
