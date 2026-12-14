# Detection quality

Measured, not asserted. `oxaudit-cli benchmark` runs the committed corpus in
[`benchmarks/corpus/`](../benchmarks/corpus) and reports precision and recall per
rule. See the [corpus documentation](corpus.md) for provenance and limits.

| | Before | After |
|---|---|---|
| Corpus precision | 46.2% | **100% on the committed authored scenarios** |
| Corpus recall | 85.7% | **100% on the committed authored scenarios** |
| Corpus size | 26 fixtures | **299 fixtures** |

The corpus is 299 fixtures: 140 positives and 159 negatives. It includes observed
false-positive shapes from oxAudit's own source or dependency trees — type
declarations, prose in Markdown, comments, environment lookups, function
parameters, JSON schemas, UI labels, hardened XML parsers, non-security uses of
`Math.random()`, the detector code that searches for PEM headers, and the benign
halves of the misconfiguration rules. It also includes six repository-authored
everyday pairs for request-derived versus constant command invocation,
concatenated versus parameterized SQL, and request-derived versus fixed outbound
URLs. Those pairs are executable regression scenarios, not an independent or
representative real-world accuracy benchmark.

The intentionally vulnerable `benchmarks` and `examples/pilot` fixtures are
excluded from production self-scans with `--ignore-dir benchmarks --ignore-dir pilot` (along with generated `node_modules`, `target`, and `dist`). Old self-scan
figures of 142 → 33 findings, six after scope triage, and 122 with the then-current
fixtures are historical observations from an earlier checkout. They are not
current counts or detection-accuracy evidence. Some historical findings were
synthetic credentials, prose, UI labels and detector strings in this repository.
Use the authored corpus only within its stated limits; this changing repository
is not an independent accuracy benchmark.

## Measured against ground truth nobody here wrote

The corpus above is written by the same people who write the rules. It answers
*"does it still do what we meant?"* and cannot answer *"is it any good?"* — so
100% on it proves less than the number looks like.

The [OWASP Benchmark](https://owasp.org/www-project-benchmark/) is the
counterweight: 2,740 generated Java servlets and 1,230 generated Python Flask
handlers, each labelled vulnerable or safe by the project that generated them.
Both are fetched rather than vendored, because they are GPL (oxAudit is
Apache-2.0), and the scheduled benchmark workflow gates each against its own
committed baseline.

```bash
node tools/fetch-external-benchmark.mjs                  # Java
node tools/fetch-external-benchmark.mjs --suite python   # Python
cargo run --release --manifest-path src-tauri/Cargo.toml --bin oxaudit-cli -- \
  external-benchmark --path benchmarks/external/owasp-benchmark
```

**Where it stands now** (2026-12-14, covered categories, pinned commits):

| Suite | Precision | Recall | False positive rate | Youden index |
|---|---|---|---|---|
| Java, first measurement kept as a baseline (2026-10-09) | 66.1% | 95.1% | 52.0% | 0.431 |
| Java, committed baseline (2026-12-14) | **92.1%** | **95.8%** | **8.8%** | **0.871** |
| Python, first baseline (2026-12-09, 8 of 14 categories) | 56.9% | 33.1% | 14.5% | 0.186 |
| Python, committed baseline (2026-12-14, all 14 categories) | **68.4%** | **85.8%** | **23.0%** | **0.628** |

Java false positives fell from 689 to 116 with recall unchanged or better in
every category. Two pieces of work did that: proving more values constant
inside a method, and then following calls into the application's other files
(see *Following calls across files* below). Python has neither yet, so most of
its false positives are values the program provably replaces with a constant.
What it gained is described in *Python and JavaScript sinks* below. The
[validation record](quality-performance-validation.md) has the per-category
figures for both suites.

The rest of this section is the history of the Java results, kept because the
mistakes it records are the useful part.

The initial run covered six Java categories (1,998 cases). Adding rules for the
remaining categories brought the scored population to all 2,740 cases:

| | First run | After acting on it |
|---|---|---|
| Cases with a rule to score | 1,998 of 2,740 | **2,740 of 2,740** |
| Precision | 67.0% | 65.0% |
| Recall | 6.1% | **95.1%** |
| False positive rate | 3.0% | 54.6% |
| Youden index (recall − FPR) | 0.030 | 0.405 |

These historical columns do not measure the same population. Rules were written for all
five categories that had none, moving 742 cases *into* the scored set, and they
arrived carrying the same false positives as everything else here — so the
Youden index reads lower than an intermediate run that covered fewer
categories. Coverage went from 73% of the benchmark to all of it; that is the
row to read.

The 2026-10-09 bounded Java local-value refinement scored the same pinned
2,740 cases: **35 fewer false alerts** (724 → 689), precision **65.0% → 66.1%**,
and aggregate recall **95.1% unchanged**, with no category recall decrease. Unknown helper returns and
unsupported paths remain conservative. The
[validation report](alert-evidence-validation-2026-10-09.md) retains the
before/after confusion matrices, exact binary provenance and measured timing
tradeoff. The narrative below describes the earlier category expansion.

The first column is what a corpus written by the rules' own authors had been
reporting as 100%. Five rules were wrong in ways no internal fixture caught,
and the two columns are the before and after of fixing them:

| Category | First run | Now | What was wrong |
|---|---|---|---|
| `xss` | no rule | **237 / 246** | Nothing was written for it |
| `ldapi` | no rule | **27 / 27** | Nothing was written for it |
| `xpathi` | no rule | **15 / 15** | Nothing was written for it |
| `securecookie` | no rule | **36 / 36** | Nothing was written for it |
| `trustbound` | no rule | 33 / 83 | Nothing was written for it |
| `crypto` | 0 / 130 | **130 / 130** | The rule read the *mode*, so `DES/CBC/PKCS5Padding` passed |
| `weakrand` | 0 / 218 | **218 / 218** | The rule needed a secret-ish variable name nearby |
| `cmdi` | 33 / 126 | **126 / 126** | The rule needed the whole `Runtime.getRuntime().exec(` chain in one expression |
| `sqli` | 0 / 272 | **272 / 272** | The rule needed the concatenation *inside* the execute call, and knew nothing about Spring |
| `hash` | 28 / 129 | **129 / 129** | `SHA1` and `SHA-1` name the same hash; only one was matched, and the algorithm is often not in the source at all |
| `pathtraver` | 0 / 133 | **123 / 133** | The rule needed the concatenation *inside* the constructor, and could not match `new java.io.File` at all |

Every one of those is the same kind of mistake: a rule written against the
shape its author pictured, and a fixture written by the same person to match.
`Runtime r = Runtime.getRuntime(); r.exec(cmd)` is not an exotic way to write
Java, and oxAudit missed 100% of command injections written that way.

`crypto` and `weakrand` reached 100% precision *and* 100% recall — those
discriminators are exact (an algorithm name, a class name), so there was
nothing to trade. The remaining figures are not good, and two separate things
produce them.

**The benchmark is built to require what oxAudit deliberately does not do.**
Its safe and vulnerable cases are frequently identical in the file being
scanned. This pair differs in nothing a reader of either file could see:

```java
// BenchmarkTest00008 — labelled vulnerable
String param = request.getHeader("BenchmarkTest00008");
String sql = "{call " + param + "}";
connection.prepareCall(sql);

// BenchmarkTest00052 — labelled safe
String param = scr.getTheValue("BenchmarkTest00052");   // returns "bar",
String sql = "{call " + param + "}";                    // in another file
connection.prepareCall(sql, TYPE_FORWARD_ONLY, ...);
```

Telling those apart requires following the call into another file. When this
was written oxAudit stopped at the enclosing function, because a wrong call
graph produces confident nonsense.

**Following calls across files.** Java scans now index the application's types,
methods and supertypes, and follow a call when its target is certain: a static
method, the class a `new` expression builds, or every implementation of a
declared project type. The callee's `return`s are read with the caller's
arguments, so `getTheValue("x")` above is a constant and the case is quiet.
Wherever the closed set of implementations could be wrong — an interface with
none in the project, a library supertype, an overload, a proxy, a lambda that
could implement the interface — the call is not followed and the finding
stays.

**The rest is real, and worth having found.** `sqli` scored 0 true positives
out of 272, because `java-sql-concat` required the concatenation to appear
*inside* the execute call while the benchmark — like most code — builds the
query into a variable first. That is a recall hole in the flagship Java rule
that the internal corpus never revealed, because every fixture written for it
happened to use the inline shape: they were written by someone who already knew
what the rule matched. Widening it to any prepare-or-execute taking a variable,
and letting dataflow resolve what that variable holds, took sqli from 0 to 174
true positives and the overall recall from 6.1% to 23.3%.

The remaining 98 were a second hole of the same kind, and a larger one: the
rule matched a `Statement` receiver, and Spring's `JdbcTemplate` has none. It
takes the whole statement as a string —

```java
jdbcTemplate.queryForObject(sql, Long.class);
```

— so oxAudit found no SQL injection at all in the most widely used data-access
layer in Java, along with none in Hibernate or JPA. `java-sql-helper` covers
those, and pins the statement to the first argument, because the values bound
beside a `?` are attacker-controlled exactly as they should be and reading them
would mean reporting the remediation. `query` and `update` are too ordinary a
pair of method names to match alone, so those two want a receiver that says
JDBC. sqli is now 272 of 272.

Not one of the 82 safe cases that use these helpers binds a parameter; they are
the same dead-branch puzzles described below.

That is the second column, and it cost precision. The rule now also reports 232
of the benchmark's safe cases, and those false positives turned out not to be
fixable — an attempt and what it cost is written up under *A trade that was
measured and refused* below. On ordinary code it still discriminates, and there
are fixtures and tests holding that line:

```java
String sql = "SELECT * FROM users WHERE id = ?";   // not reported
String sql = "SELECT * FROM users WHERE id = " + request.getParameter("id");  // reported
```

Taking the trade follows from a principle stated further up rather than from
the score: undetermined keeps the finding, because a false negative in a
security scanner costs more than a false positive.

Every category the Benchmark scores now has a rule, so nothing is counted in
the separate "no rule" column. It still exists, because which categories belong
there is read from the rule table rather than listed anywhere: each rule added
moved its category on its own, and each time the test asserting that category
was uncovered failed exactly as it should have.

`securecookie` reached 100% precision and 100% recall — `setSecure(false)` is
an unambiguous statement about a cookie, and 36 of 36 vulnerable cases make it.

`trustbound` is at 39.8% recall on purpose. The Benchmark counts two things
under CWE-501: an attacker choosing the *session key*, and any request value
stored in the session at all. oxAudit reports the first and not the second,
because the second is what every login form does:

```java
session.setAttribute(request.getParameter("key"), value);   // reported
session.setAttribute("userId", request.getParameter("id"));  // not reported
```

That costs 50 true positives here. It is the same trade already made for path
traversal and SSRF, for the same reason: a rule nobody leaves switched on
catches nothing.

`pathtraver` went from 0 true positives to 123 of 133, and the whole of that
came from finding out that the rule could not fire at all. It matched
`new File(` and a `+` in the same parentheses; a servlet writes the
concatenation a statement earlier and spells the type `new java.io.File`, so
the pattern was unfirable on every one of the 133 vulnerable cases. Rewriting
it to match the sink and let the dataflow analysis decide exposed four things
the analysis could not follow — a loop variable bound by `for (Cookie c :
request.getCookies())`, a value read back out of an array or a cast, a method
called on tainted data, and a value handed through any unmodelled call at all.
Each is now followed, and the last one only in the direction that adds taint:
a tainted operand makes the call tainted, while a constant one still leaves it
`Unknown`. Folding the operands and returning the fold is the textbook version
and it stays refused, for the reason under *A trade that was measured and
refused*.

The cost is 114 false positives out of 135 safe cases, and they are the same
dead-branch puzzles that defeat `cmdi` below — a `switch` on `"ABC".charAt(1)`,
a `list.remove(0)` before a `get(1)`. Not one of the 135 uses a real defense;
the rule's own remediation, canonicalise and check containment, is recognised
and suppresses the finding when it appears. What keeps the rule usable on
ordinary code is unchanged: CWE-22 still requires an inbound origin, so a path
that merely arrives as a parameter is not reported.

`hash` reached 129 of 129 at 100% precision by reading the properties file.
The 40 cases that were missed all say

```java
String algorithm = props.getProperty("hashAlg1", "SHA512");
MessageDigest.getInstance(algorithm);
```

and `benchmark.properties` says `hashAlg1=MD5`. The literal in the source is
the value that applies only when the key is *absent*, so reading the source
alone gets the answer exactly backwards — it reports SHA-512 for an
application that ships MD5. 33 safe cases have the identical shape with a key
that resolves to SHA-256, and they stay silent.

So oxAudit now indexes the `.properties` files in the scan target and resolves
`getProperty` against them. Three rules follow from that, and the direction is
the opposite of this scanner's usual one: an algorithm name that cannot be
resolved produces no finding at all, because the finding asserts that a broken
algorithm is in use and asserting that without knowing the algorithm would be
making it up. A key two files disagree about resolves to nothing, for the same
reason — which one runs is a deployment decision.

The same mechanism now covers ciphers. `crypto` was already at 130 of 130, but
by luck: the vulnerable cases happen to write `DESede/ECB/PKCS5Padding` as the
literal default beside the configuration key. An application whose code
defaults to AES and whose properties file says DES was being missed, and is
not any more.

And `cmdi` now scores a Youden index of **0.000** — it finds all 126
vulnerable cases and flags all 125 safe ones. That is worth being plain about
rather than burying, because it looks like the rule discriminates nothing. On
ordinary code it does: a literal command is suppressed and a request-derived
one is reported, and there are fixtures for both. What defeats it here is how
the Benchmark builds a safe case:

```java
int num = 86;
if ((7 * 42) - num > 200) bar = "This_should_always_happen";
else bar = param;                    // dead: 294 − 86 is always > 200
String[] args = {a1, a2, "echo " + bar};
```

Separating that from the vulnerable version needs constant folding and
dead-branch elimination. oxAudit's documented behaviour is the exact opposite
— *a variable reassigned in a branch counts as tainted if any reaching
definition is tainted* — chosen deliberately to over-approximate toward
reporting. So these are the stated design producing the result it was designed
to produce, and the fix is not a better `cmdi` rule.

Taking the recall was still right. Missing every command injection written in
two statements is a hole no amount of benchmark score justifies keeping.

### A trade that was measured and refused

The 150 false SQL reports break down as 105 values passed through a helper
resolved by reflection, 33 carried through a `HashMap` or `StringBuilder` and
back out, and the rest dead branches guarded by arithmetic that is always true.

The first group has an obvious fix, and it is the standard one: treat an
unmodelled callee as a function of its arguments, so `doSomething("literal")`
is constant and `doSomething(param)` is not. Implemented and measured, that
removed **28 false positives** — and introduced **11 false negatives**:

```java
String param = scr.getTheParameter("BenchmarkTest00043");   // request data
String sql = "INSERT INTO users ... '" + param + "'";       // no longer reported
```

An accessor taking a constant key and returning request data is not a corner
case; `getProperty`, `config.get`, and every framework's parameter helper have
that shape. The trade was 28 reports a reviewer dismisses in a second against
11 hidden SQL injections, so it was reverted. A test pins the shape, and names
the measurement, so the same trade cannot be made again by accident.

Following calls across files does not make that trade. It reads what the
helper actually returns: `getTheParameter` returns `request.getParameter(key)`,
which is request data whatever the key, so the case above is still reported.

Two smaller findings from the same investigation *were* sound, and both fix
real code even though the Benchmark cannot show it — its SQL values are never
constant, so an unresolved argument beside them changes nothing there:

```java
statement.execute(sql, Statement.RETURN_GENERATED_KEYS);  // was reported
runtime.exec(new String[] {"ls", "-la"});                 // was reported
```

One unresolved argument makes a whole call unresolved, so a flags constant or
a literal array sitting *next to* the argument a rule cares about was deciding
the outcome. A SCREAMING_SNAKE_CASE member now reads as the compile-time
constant it is, and a collection of literals as the constant it is. The second
needs no convention; the first is drawn tightly enough that `config.userInput`
cannot qualify, and there is a test for that.

Whether a weak generator matters is a question the tool refuses to answer on
its own. `java-insecure-random` asks whether a *secret* came from one and is
high severity when it can tell; `java-weak-prng` says only that the generator
is not cryptographic, at low severity, and asks a person to decide. The precise
rule supersedes the broad one at the same site, so a reviewer is never asked
the vague question and the sharp one about the same line.

## Scope: which files, and where inside them

Scope ranks and annotates rather than deleting, because "usually noise" is not
"always noise". A hardcoded credential in a fixture is nearly always benign; a
misconfigured `nginx.conf` under `test/` is not, so infrastructure outranks
every exclusion.

Path answers *which file*, and it is right about files. It is silent about
*position*, and in Rust that silence was most of the noise: `#[cfg(test)]`
modules sit at the bottom of the production file they exercise, so their fixture
credentials were reported at full production priority — 20 of 32 findings here,
the largest single category of benign results and indistinguishable from real
ones. A further five sit in `*_tests.rs` files, where the `#[cfg(test)]` marker
is in the *parent* module and the file name is the only local evidence.

Reclassifying hides findings from the default view, so every position signal is
one a compiler or test framework enforces, never a naming habit:

| Language | Signal |
|---|---|
| Rust | `#[cfg(test)]`, `#[test]` — not compiled into a release binary at all |
| Java | JUnit's `@Test` family, including lifecycle annotations that build fixtures |
| Python | `def test_*`, `class Test*` — what pytest and unittest collect on |
| Go | `func TestXxx(t *testing.T)`, keyed on the `testing` parameter, not the name |

`#[cfg(not(test))]` is the opposite claim and is explicitly not matched: it marks
code that exists *only* in release builds, which is the last place to hide a
finding.

JavaScript and TypeScript are deliberately absent. `describe`, `it`, and `test`
are ordinary identifiers an application file may legitimately define, and the
path rules already cover `.test.ts`, `.spec.ts`, and `__tests__/`. The marginal
recall was not worth a rule that could hide a real finding in shipped code.

Two defects the corpus found on its first run:

- `generic-password` matched `\bpassword\b`, and an underscore is a word
  character, so `DB_PASSWORD` and `DATABASE_PASSWORD` never matched. The rule
  responsible for 111 of the 142 findings here also missed the commonest real
  credential shape there is.
- Its separator class `[^A-Za-z0-9]{0,10}` included newlines, so the word
  "secret" on one line paired with an unrelated token three lines below.

## Throughput

`cargo bench --bench scanning` measures the per-file work. Figures below are the
median of a run on an Apple M-series laptop, so treat them as ratios rather than
absolutes:

| Stage | Throughput |
|---|---|
| Source pattern rules | 400–840 MiB/s |
| Secret rules (42 rules over every file) | 210–290 MiB/s |
| Syntax analysis (tree-sitter parse + span collection) | 15–21 MiB/s |

Throughput is flat across three orders of magnitude of input size, which is the
property that actually matters: a rule change that made matching quadratic would
show up here as throughput falling as files grow.

Syntax analysis is roughly 40× more expensive than rule matching, so a file is
parsed only when a match needs the tree to qualify it: a secret or pattern hit to
place in code or a comment, or the Rust SQL rule, which matches a view of the file
with comments and strings blanked. A file where no rule matched is never parsed,
and that is most files. On a 227 MB corpus of real Rust, C and JavaScript (8,600
files) this cut scan CPU time from 10.8 to 4.2 seconds with identical findings;
the scan takes under a second of wall time on an 18-core laptop.

## Dataflow

A pattern rule can say "this is `eval(`". It cannot say whether the argument is
a string literal or something a request body controls — and that is the whole
difference between a finding and a nuisance.

For the supported languages, oxAudit now traces the value reaching a sink within
its enclosing function:

```js
eval("2 + 2")               // constant — not reported
const E = "1 + 1"; eval(E)  // resolves to a literal — not reported
eval(userInput)             // parameter — reported
eval(req.body.expr)         // request data — reported
```

A call chain is one expression: if any link takes a value an attacker chooses,
the whole chain does.

```rust
Command::new("sh").arg("-lc").arg("ls").status()   // fixed — not reported
Command::new("sh").arg("-lc").arg(user).status()   // reported
```

A transform that neutralizes the sink's weakness clears it:

```js
eval(parseInt(userInput, 10))   // coerced to a number — not reported
eval(escapeHtml(userInput))     // escapes markup, not code — still reported
```

Sanitizers are matched to the CWE they actually neutralize, never applied
generically. `escapeHtml` clears an XSS sink and nothing else; `shlex.quote`
clears command injection and nothing else. A transform that is merely *named*
like a sanitizer counts for nothing — guessing there produces a false negative,
which is the expensive direction.

## When the weakness is the call, not its input

Two classes added in this round are not about a value flowing into a sink at
all, which is what makes them worth stating separately.

**XXE (CWE-611)** is a property of how a parser was *configured*.
`DocumentBuilderFactory.newInstance()` takes no arguments; there is no input to
trace. What decides it is whether the hardening appears anywhere in the file:

```java
var factory = DocumentBuilderFactory.newInstance();                  // reported
factory.setFeature(DISALLOW_DOCTYPE_DECL, true);                     // not reported
```

**Weak randomness (CWE-338)** depends on what the value is *for*, not where it
came from. `Math.random()` is correct for animation jitter and wrong for a
session token, and the same call site is both.

Rule guards are matched against code **and string literals, but never
comments**. The distinction is load-bearing in both directions: a
`// TODO: switch to defusedxml` is a plan rather than a mitigation, while
`setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` puts
the only evidence of the real fix inside a quoted feature URI.

Both directions were caught by fixtures rather than by reasoning — first a
fixture whose own explanatory comment suppressed the finding it existed to
prove, then a hardened-parser fixture that passed only because it happened to
call `setExpandEntityReferences(false)` as well, masking a guard that could
never fire on the commonest spelling of the fix.

## When the call is the defect, restated

The XXE and weak-randomness work above established that some weaknesses are
about the call rather than its input. Adding three languages showed that the
same idea has a second half: for those classes, argument taint must not be
allowed to *clear* a finding either.

```js
crypto.createHash("md5")                      // reported
Math.random().toString(36).slice(2)           // reported
```

Both were being suppressed. `createHash("md5")` takes one argument and it is
the constant naming the broken hash — read as "nobody can choose this value,
so nothing can go wrong". `Math.random()` was cleared by the constant `2` in a
downstream `.slice(2)`, because the chain it sits in is what supplies the
arguments.

Neither is subtle once stated, and both hid for the same reason: the first only
misreported when the call stood alone, since a chained `.update(data)` made the
chain tainted and reported it anyway. Weakness classes CWE-338, CWE-611,
CWE-327, and CWE-295 are now exempt from argument-based clearing.

## What the analysis tells a reviewer

The review model treats a finding as a *candidate* until something tries to
disprove it, through five falsification gates. The dataflow analysis is an
automated attempt at exactly that, so it answers the gates in the same
vocabulary a person uses, and the review form starts from its answers:

| What it found | Gate | Verdict |
|---|---|---|
| The value traces to a parameter or external input | Attacker control | survives |
| Sanitization is present but covers a different weakness | Effective sanitization | survives |

The second row is the one worth having. `eval(escapeHtml(userInput))` reports
with *"passes through `escapeHtml()`, which neutralizes CWE-79 and not CWE-95"* —
someone wrote that call believing it made the line safe, and saying so is more
useful than either hiding the finding or reporting it bare.

**No suggestion ever eliminates a finding.** An eliminating verdict is a
dismissal, and the review model requires a person to make one — the same line
the assistant is held to. A recorded human answer is never overwritten by a
machine one.

## Known limitation: caller-supplied values

For two weakness classes, a caller-supplied value is the ordinary case rather
than the defect. An HTTP helper takes a URL; a path helper takes a name.

```js
async function get(url) { return fetch(url); }        // NOT reported
app.get("/p", (req) => fetch(req.query.url));         // reported
```

Path traversal (CWE-22) and SSRF (CWE-918) are therefore reported only when the
value traces to an inbound source — a request, argv, an environment read —
rather than to any parameter. Whether a parameter is reachable from a request
handler needs a call graph oxAudit does not build.

This is a deliberate trade of recall for usability, and it is a large one:
reporting these on any parameter fired 148 times across a single dependency
tree, half of every finding. A rule nobody leaves switched on catches nothing.
Every other weakness class still reports on any non-constant value.

Three limits, stated because they bound what the result means:

- **Twelve languages.** JavaScript/TypeScript, Python, Java, Rust, Go, PHP,
  Ruby, C, C++, C#, Kotlin, and Swift. A language without a grammar is never
  suppressed on a guess — it is scanned on text alone, and every match stands.
  Grammars are selected at build time, so `oxaudit-cli languages` tells you
  which ones are in the binary you are holding.
- **Infrastructure file kinds at the text tier.** Dockerfiles, Terraform,
  Kubernetes/YAML manifests, and CI workflow files are scanned with dedicated
  misconfiguration rules. No grammar covers them yet, so nothing in them is
  suppressed on a guess — the rules anchor on the format's structure (block
  windows, line-anchored keys, `run:` lines) instead.
- **Mostly intraprocedural.** Analysis stops at the enclosing function, except
  for Java calls whose target is certain: static methods, the class a `new`
  expression builds, and every implementation of a declared project type. A
  call whose set of targets could be wrong is not followed, so the finding
  stays. Other languages do not follow calls yet.
- **Undetermined keeps the finding.** Only a value *positively shown* to be
  constant is suppressed. Every case the analysis cannot decide is still
  reported — a false negative in a security scanner costs more than a false
  positive.
- **Not flow-sensitive.** A variable reassigned in a branch counts as tainted if
  any reaching definition is tainted, which over-approximates toward reporting.

Adding the constant-argument cases to the corpus dropped precision from 100% to
71.4% without changing a single rule. Dataflow returns it to 100% with recall
unchanged.

## Python and JavaScript sinks

Two kinds of mistake kept Python recall at 33% and hid the same defects in
JavaScript.

**The analysis lost the attacker's value.** `cmd = "ping "; cmd += host` was read
as the constant `"ping "`, because only plain assignments counted, and a command
injection was cleared as safe. The same happened to `argv.append(host)`, to
`"SELECT " f"{name}"`, and to `const { id } = req.params`. All of these are now
followed. In the other direction, any variable *named* `query`, `params` or
`body` counted as request data, so `query = "SELECT 1"` was reported. Now what
the function assigns decides, and the name counts only when nothing does.

**Some calls are too common to report on sight.** `res.send(...)`,
`redirect(...)`, `cursor.execute(sql)` and `open(path)` appear in every
application, so there was no rule for them. The rules added for these report only
what the analysis *proves*: that text from the request reaches the page, the
redirect target or the path, or that a statement containing SQL was assembled
from a value that is not constant. Their undecided cases stay silent, the
opposite of every other rule here. `scanners/sink_gates.rs` holds the conditions.

The benchmark did not decide these rules alone. On 2026-12-14 they were run over
Django, Flask, FastAPI, Express, Ghost, Superset, Redash, NodeGoat and Juice
Shop. The request rules reported nothing in the first seven, and found NodeGoat's
open redirect. The SQL and NoSQL rules found Juice Shop's login, search, order
tracking and review injections, which the earlier rules missed. Most of what they
report in Superset, Ghost and Redash is a table or column name passed in by a
caller: assembled SQL that needs a look, not proof of a vulnerability.

`py-xxe` was wrong in the other direction. It said Python's standard parsers
resolve external entities. They do not by default, and it flagged every
`ElementTree.parse()`. It now needs the code to switch the feature on, and
`py-lxml-entities` covers `lxml` parsers that do the same.

## Confidence tiers

Every finding records how far oxAudit could qualify it:

- **`syntax`** — a grammar parsed the file and the match sits in code, not in a
  comment or a string literal. Available for JavaScript/TypeScript, Python,
  Java, Rust, and Go.
- **`text`** — the rule matched raw file text; no grammar was available.

A language without a grammar is never suppressed on a guess. A false negative in
a security scanner is worse than a false positive, so the absence of a parser
means every match stands and says so.

## Measured next steps

- Expand deterministic source, secret, dependency, binary, and cross-platform
  corpora before making representative recall claims.
- Add an explicit trust/mapping workflow before SARIF or VEX imports can affect
  local findings or review state.
- Migrate built-in source/secret snapshots into the declarative pack format only
  as each rule gains positive/negative fixture provenance.
- Consider CFG/data-flow work only if the bounded object tier demonstrates
  benchmark value; it is intentionally not a decompiler today.

See the [implementation status](architecture/2026-08-21-implementation-status.md)
for shipped evidence and deliberate limits.
