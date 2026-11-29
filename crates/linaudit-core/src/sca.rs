//! Motor SCA (Security Configuration Assessment) compatible con el formato YAML
//! utilizado en Atomicorp / AWP Agent / Wazuh.
//!
//! Soporta políticas en YAML con reglas:
//!   - `c:<comando> -> r:<regex>`
//!   - `not c:<comando> -> r:<regex>`
//!   - `f:<archivo> -> r:<regex>`
//!   - `not f:<archivo> -> r:<regex>`
//!   - `d:<directorio> -> <extensiones> -> r:<regex>`
//!   - `d:<directorio> -> r:<regex>`
//!   - `not d:<directorio> -> ...`
//! Y condiciones: `all`, `any`, `none`. Una condición desconocida, una regla
//! que no se puede interpretar, o un archivo que no se pudo leer no cuentan
//! como "no coincidió": el control queda en error.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Deserializer};

use crate::checks::util::{file_mode, live_command_timeout, Timed};
use crate::checks::walk::scan_timeout;
use crate::checks::Context;
use crate::model::{Emitter, ResultExt, Severity};
use crate::tr;

/// Tope de un `c:`: un comando colgado no puede frenar toda la auditoría.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Profundidad máxima de un `d:` o del descubrimiento de políticas.
/// La raíz es 0. Si un directorio en el límite todavía tiene hijos, el
/// recorrido se considera incompleto y el control queda en error.
const WALK_MAX_DEPTH: usize = 32;

/// Metadatos de la política.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyMeta {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub regex_type: Option<String>,
}

/// Identificador de control: puede ser un entero o un string en YAML.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CheckId {
    Int(u64),
    Str(String),
}

impl CheckId {
    pub fn as_str(&self) -> String {
        match self {
            CheckId::Int(n) => n.to_string(),
            CheckId::Str(s) => s.clone(),
        }
    }
}

impl<'de> Deserialize<'de> for CheckId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Int(u64),
            Str(String),
        }
        match Helper::deserialize(deserializer)? {
            Helper::Int(n) => Ok(CheckId::Int(n)),
            Helper::Str(s) => Ok(CheckId::Str(s)),
        }
    }
}

/// Un control individual dentro de una política YAML.
#[derive(Debug, Clone, Deserialize)]
pub struct ScaCheck {
    pub id: CheckId,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub compliance: Option<serde_norway::Value>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
}

/// Una política completa cargada desde un archivo YAML.
#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub policy: PolicyMeta,
    #[serde(default)]
    pub variables: Option<HashMap<String, String>>,
    #[serde(default)]
    pub checks: Vec<ScaCheck>,
}

#[derive(Debug, Clone)]
pub enum RuleTarget {
    Command(String),
    File(PathBuf),
    Directory { path: PathBuf, extensions: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct ParsedRule {
    pub target: RuleTarget,
    pub regex: Regex,
    pub pattern: String,
    pub negate: bool,
}

impl ParsedRule {
    /// Parsea una regla de texto con formato `target -> [exts ->] r:regex`.
    /// El patrón es el escalar ya decodificado por el parser YAML: los escapes
    /// de la expresión regular se escriben en comillas simples, o con `\\` dentro
    /// de comillas dobles. No se reescribe el archivo completo.
    pub fn parse(rule_text: &str, variables: Option<&HashMap<String, String>>) -> Result<Self, String> {
        let trimmed = rule_text.trim();
        let (negate, body) = if let Some(rest) = trimmed.strip_prefix("not ") {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };

        let Some((first, rest)) = body.split_once("->") else {
            return Err(tr!("rule has no '->' separator: {rule}", rule = rule_text));
        };
        let first = first.trim();
        // El `->` de la estructura es el que introduce `r:`. Un `->` adentro del
        // patrón (por ejemplo `a->b`) forma parte de la expresión regular.
        let (extensions, pattern) = if first.starts_with("d:") {
            split_directory_rest(rest.trim())?
        } else {
            let rest = rest.trim();
            let Some(pat) = rest.strip_prefix("r:") else {
                return Err(tr!("rule must end with 'r:': {part}", part = rest));
            };
            (None, pat.trim())
        };

        let regex = regex::RegexBuilder::new(pattern)
            .multi_line(true)
            .build()
            .map_err(|e| tr!("invalid regex '{pattern}': {err}", pattern = pattern, err = e))?;

        if let Some(cmd) = first.strip_prefix("c:") {
            let cmd_str = resolve_vars(cmd.trim(), variables)?;
            Ok(ParsedRule {
                target: RuleTarget::Command(cmd_str),
                regex,
                pattern: pattern.to_string(),
                negate,
            })
        } else if let Some(file) = first.strip_prefix("f:") {
            let file_str = resolve_vars(file.trim(), variables)?;
            Ok(ParsedRule {
                target: RuleTarget::File(PathBuf::from(file_str)),
                regex,
                pattern: pattern.to_string(),
                negate,
            })
        } else if let Some(dir) = first.strip_prefix("d:") {
            let dir_str = resolve_vars(dir.trim(), variables)?;
            let extensions = extensions.unwrap_or_else(|| vec!["*".to_string()]);
            Ok(ParsedRule {
                target: RuleTarget::Directory { path: PathBuf::from(dir_str), extensions },
                regex,
                pattern: pattern.to_string(),
                negate,
            })
        } else {
            Err(tr!("unknown rule prefix (expected c:, f: or d:): {prefix}", prefix = first))
        }
    }
}

/// Separa la extensión opcional del patrón de un `d:`. El separador estructural
/// es ` -> ` cuyo lado derecho empieza con `r:`; se usa el último que cumple eso
/// para que el patrón pueda contener ` -> `.
fn split_directory_rest(rest: &str) -> Result<(Option<Vec<String>>, &str), String> {
    let mut end = rest.len();
    while let Some(i) = rest[..end].rfind(" -> ") {
        let right = rest[i + 4..].trim();
        if let Some(pat) = right.strip_prefix("r:") {
            let left = rest[..i].trim();
            let extensions = if left.is_empty() {
                None
            } else {
                Some(left.split('|').map(|ext| ext.trim().to_string()).filter(|ext| !ext.is_empty()).collect())
            };
            return Ok((extensions, pat.trim()));
        }
        end = i;
    }
    if let Some(pat) = rest.strip_prefix("r:") {
        return Ok((None, pat.trim()));
    }
    Err(tr!("rule must end with 'r:': {part}", part = rest))
}

fn var_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)").expect("variable regex"))
}

/// Sustituye `$NOMBRE` de una sola pasada. El cuantificador es goloso, así que
/// `$HOMEDIR` no queda reescrito por `$HOME`. Una variable ausente es un error:
/// dejarla literal haría que la regla apunte a una ruta que no existe y cuente
/// como "no coincidió".
fn resolve_vars(input: &str, variables: Option<&HashMap<String, String>>) -> Result<String, String> {
    let mut missing: Option<String> = None;
    let out = var_regex().replace_all(input, |caps: &regex::Captures| {
        let name = &caps[1];
        let with_dollar = format!("${name}");
        if let Some(vars) = variables {
            if let Some(val) = vars.get(name).or_else(|| vars.get(&with_dollar)) {
                return val.clone();
            }
        }
        if missing.is_none() {
            missing = Some(name.to_string());
        }
        caps[0].to_string()
    });
    match missing {
        Some(name) => Err(tr!("undefined variable ${name}", name = name)),
        None => Ok(out.into_owned()),
    }
}

/// Estado compartido para no repetir el mismo comando dentro de una política.
#[derive(Default)]
pub struct CommandCache {
    cache: Mutex<HashMap<String, Result<String, String>>>,
}

impl CommandCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_run(&self, ctx: &Context, cmd: &str) -> Result<String, String> {
        if let Some(cached) = self.cache.lock().unwrap().get(cmd).cloned() {
            return cached;
        }
        let out = run_command(ctx, cmd);
        self.cache.lock().unwrap().insert(cmd.to_string(), out.clone());
        out
    }
}

fn run_command(ctx: &Context, cmd: &str) -> Result<String, String> {
    // El código de salida no decide el resultado: `systemctl is-enabled` imprime
    // `disabled` y sale con 1, y la regla CIS matchea esa salida. Lo que no puede
    // contar como "no coincidió" es un comando que no llegó a correr.
    let limit = COMMAND_TIMEOUT.min(scan_timeout());
    match live_command_timeout(ctx, "sh", &["-c", cmd], limit) {
        Some(Timed::Done(out)) => {
            // 127: el comando no existe. 126: no se pudo ejecutar. `systemctl
            // is-enabled` sale con 1 y deja el estado en stdout: eso sí se evalúa.
            if matches!(out.code, Some(126 | 127)) && out.stdout.is_empty() {
                return Err(tr!("could not run command").to_string());
            }
            let mut s = out.stdout;
            if !out.stderr.is_empty() {
                if !s.is_empty() && !s.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str(&out.stderr);
            }
            Ok(s)
        }
        Some(Timed::TimedOut) => Err(tr!("command timed out after {secs}s", secs = limit.as_secs())),
        None => Err(tr!("could not run command").to_string()),
    }
}

/// Resultado de un control. `Error` no es un fallo de cumplimiento ni un pass:
/// la regla no se pudo evaluar, y puntuarla como limpia sería un falso negativo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckVerdict {
    Pass,
    Fail { matched_files: Vec<String> },
    Error { detail: String },
}

/// Evalúa una regla contra el entorno del contexto.
/// `Ok` es el resultado ya aplicado `not`. `Err` significa que no se pudo evaluar.
pub fn evaluate_rule(
    rule: &ParsedRule,
    ctx: &Context,
    cmd_cache: &CommandCache,
    matched_files: &mut Vec<String>,
) -> Result<bool, String> {
    let raw = match &rule.target {
        RuleTarget::Command(cmd) => {
            if !ctx.is_live() {
                false
            } else {
                let output = cmd_cache.get_or_run(ctx, cmd)?;
                rule.regex.is_match(&output)
            }
        }
        RuleTarget::File(rel_path) => {
            let Some(logical) = rel_path.to_str() else {
                return Err(tr!("could not read {path}: {err}", path = rel_path.display(), err = "not utf-8"));
            };
            match read_text(&ctx.path(logical))? {
                Some(content) => {
                    let matched = rule.regex.is_match(&content);
                    if matched {
                        matched_files.push(logical.to_string());
                    }
                    matched
                }
                None => false,
            }
        }
        RuleTarget::Directory { path, extensions } => {
            let Some(logical) = path.to_str() else {
                return Err(tr!("could not read {path}: {err}", path = path.display(), err = "not utf-8"));
            };
            let mut any = false;
            // `Path::exists` es false también cuando un directorio padre no se
            // puede recorrer. Solo "no existe" es una ausencia; el resto es error.
            for node in walk_tree(ctx, logical)? {
                if !node.file || !extensions.iter().any(|ext| file_matches_ext(&node.name, ext)) {
                    continue;
                }
                match read_text(&node.real)? {
                    Some(content) if rule.regex.is_match(&content) => {
                        any = true;
                        matched_files.push(node.logical);
                    }
                    Some(_) | None => {}
                }
            }
            any
        }
    };
    Ok(if rule.negate { !raw } else { raw })
}

/// `None` si el archivo no existe (la regla no coincide). Error si existe pero
/// no se pudo leer: para `not` y `none` eso no es lo mismo que "el patrón no está".
fn read_text(path: &Path) -> Result<Option<String>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(tr!("could not read {path}: {err}", path = path.display(), err = e)),
    }
}

/// Compara el token de extensión de Wazuh con la extensión real del archivo.
/// `conf`, `.conf`, `\.conf$` y `r:.*\.conf` matchean `sshd.conf` y no
/// `sshd_config` ni `conf.bak`.
fn file_matches_ext(name: &str, token: &str) -> bool {
    if token == "*" {
        return true;
    }
    let want = normalize_ext_token(token);
    if want.is_empty() {
        return false;
    }
    match name.rsplit_once('.') {
        Some((_, ext)) => ext == want,
        None => false,
    }
}

fn normalize_ext_token(token: &str) -> &str {
    let mut t = token.trim();
    if let Some(rest) = t.strip_prefix("r:") {
        t = rest.trim();
    }
    if let Some(rest) = t.strip_suffix('$') {
        t = rest;
    }
    if let Some(rest) = t.strip_prefix(".*\\.") {
        t = rest;
    } else if let Some(rest) = t.strip_prefix("\\.") {
        t = rest;
    } else if let Some(rest) = t.strip_prefix('.') {
        t = rest;
    }
    t
}

struct Node {
    name: String,
    logical: String,
    real: PathBuf,
    file: bool,
}

/// Recorre sin seguir enlaces simbólicos, con tope de profundidad y de tiempo.
/// Un error al leer un directorio anidado no se salta: una política `none` no
/// puede dar pass sobre un árbol incompleto. `walk` del resto del motor
/// descarta esos errores, por eso este recorrido es propio.
fn walk_tree(ctx: &Context, logical: &str) -> Result<Vec<Node>, String> {
    let mut nodes = Vec::new();
    let mut hit_depth = false;
    let deadline = Instant::now() + scan_timeout();
    walk_rec(ctx, logical, 0, deadline, &mut nodes, &mut hit_depth)?;
    if Instant::now() > deadline {
        return Err(tr!("directory scan timed out: {path}", path = logical));
    }
    if hit_depth {
        return Err(tr!("directory scan stopped at the depth limit: {path}", path = logical));
    }
    Ok(nodes)
}

fn walk_rec(
    ctx: &Context,
    logical: &str,
    depth: usize,
    deadline: Instant,
    nodes: &mut Vec<Node>,
    hit_depth: &mut bool,
) -> Result<(), String> {
    if Instant::now() > deadline {
        return Ok(());
    }
    let real = ctx.path(logical);
    let meta = match fs::symlink_metadata(&real) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(tr!("could not list {path}: {err}", path = logical, err = e)),
        Ok(m) => m,
    };
    let name = logical.rsplit('/').next().unwrap_or(logical).to_string();
    let symlink = meta.file_type().is_symlink();
    let file = meta.file_type().is_file();
    if depth == 0 && symlink {
        return Err(tr!("{path} is a symlink", path = logical));
    }
    if depth > 0 && (symlink || file) {
        nodes.push(Node { name, logical: logical.to_string(), real: real.clone(), file });
    }
    if symlink || !meta.is_dir() {
        return Ok(());
    }
    if depth >= WALK_MAX_DEPTH {
        match fs::read_dir(&real) {
            Ok(dir) => {
                if dir.count() > 0 {
                    *hit_depth = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(tr!("could not list {path}: {err}", path = logical, err = e)),
        }
        return Ok(());
    }
    let entries = fs::read_dir(&real).map_err(|e| tr!("could not list {path}: {err}", path = logical, err = e))?;
    for entry in entries {
        let entry = entry.map_err(|e| tr!("could not list {path}: {err}", path = logical, err = e))?;
        let child_name = entry.file_name();
        let child_name = child_name.to_string_lossy();
        let child = if logical == "/" { format!("/{child_name}") } else { format!("{logical}/{child_name}") };
        walk_rec(ctx, &child, depth + 1, deadline, nodes, hit_depth)?;
    }
    Ok(())
}

enum Cond {
    All,
    Any,
    None,
}

fn condition(raw: Option<&str>) -> Result<Cond, String> {
    // Ausente significa `all`, igual que Wazuh. Un valor presente se recorta:
    // `none ` no puede caer en el default y dejar de detectar.
    match raw.unwrap_or("all").trim().to_ascii_lowercase().as_str() {
        "all" => Ok(Cond::All),
        "any" => Ok(Cond::Any),
        "none" => Ok(Cond::None),
        other => Err(tr!("unknown condition '{cond}'", cond = other)),
    }
}

/// Evalúa un control completo.
pub fn evaluate_check(
    check: &ScaCheck,
    variables: Option<&HashMap<String, String>>,
    ctx: &Context,
    cmd_cache: &CommandCache,
) -> CheckVerdict {
    let mut matched_files = Vec::new();
    let mut outcomes = Vec::new();
    let mut errors = Vec::new();

    for rule_str in &check.rules {
        match ParsedRule::parse(rule_str, variables) {
            Ok(rule) => match evaluate_rule(&rule, ctx, cmd_cache, &mut matched_files) {
                Ok(outcome) => outcomes.push(outcome),
                Err(e) => errors.push(e),
            },
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return CheckVerdict::Error { detail: errors.join("\n") };
    }

    let cond = match condition(check.condition.as_deref()) {
        Ok(c) => c,
        Err(detail) => return CheckVerdict::Error { detail },
    };
    let passed = match cond {
        Cond::All => outcomes.iter().all(|r| *r),
        Cond::Any => outcomes.iter().any(|r| *r),
        Cond::None => outcomes.iter().all(|r| !*r),
    };
    if passed { CheckVerdict::Pass } else { CheckVerdict::Fail { matched_files } }
}

/// Ejecuta todas las comprobaciones de una política y las emite mediante `Emitter`.
pub fn run_policy(policy: &Policy, ctx: &Context, em: &mut Emitter) {
    let cmd_cache = CommandCache::new();

    for check in &policy.checks {
        let verdict = evaluate_check(check, policy.variables.as_ref(), ctx, &cmd_cache);
        // El id del control es local a la política. Sin el id de la política,
        // dos archivos con `id: 1` comparten `SCA-1` y una excepción tapa ambos.
        let check_id = format!("SCA-{}-{}", policy.policy.id, check.id.as_str());
        let severity = check.severity.unwrap_or(Severity::Medium);
        match verdict {
            CheckVerdict::Pass => {
                em.pass(&check_id, severity, &check.title);
            }
            CheckVerdict::Fail { matched_files } => {
                let mut detail = check.rationale.clone().unwrap_or_else(|| check.description.clone().unwrap_or_default());
                if !matched_files.is_empty() {
                    if !detail.is_empty() {
                        detail.push('\n');
                    }
                    detail.push_str(&tr!("matched files: {files}", files = matched_files.join(", ")));
                }
                let mut fail = em.fail(&check_id, severity, &check.title);
                if !detail.is_empty() {
                    fail = fail.with_detail(detail);
                }
                if let Some(fix) = &check.remediation {
                    fail.with_fix(fix.clone());
                }
            }
            CheckVerdict::Error { detail } => {
                em.error(&check_id, severity, &check.title).with_detail(detail);
            }
        }
    }
}

/// Carga una política desde una cadena YAML, sin reescribir escapes del archivo.
pub fn load_policy_str(yaml_str: &str) -> Result<Policy, String> {
    serde_norway::from_str(yaml_str).map_err(|e| e.to_string())
}

/// Carga un archivo de política YAML.
pub fn load_policy_file(path: &Path) -> Result<Policy, String> {
    let content = fs::read_to_string(path).map_err(|e| tr!("could not read {path}: {err}", path = path.display(), err = e))?;
    load_policy_str(&content).map_err(|e| tr!("YAML error in {path}: {err}", path = path.display(), err = e))
}

/// El directorio de drop-in se carga solo y sus `c:` corren como root. El
/// directorio y cada archivo tienen que ser de root y no ser escribibles por
/// el grupo ni por otros; un enlace simbólico tampoco se sigue.
fn trusted(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| tr!("could not stat {path}: {err}", path = path.display(), err = e))?;
    if meta.file_type().is_symlink() {
        return Err(tr!("{path} is a symlink", path = path.display()));
    }
    if meta.uid() != 0 {
        return Err(tr!("{path} is not owned by root", path = path.display()));
    }
    let mode = file_mode(path).ok_or_else(|| tr!("could not stat {path}: {err}", path = path.display(), err = "metadata"))?;
    if mode & 0o022 != 0 {
        return Err(tr!(
            "{path} is group or world writable (mode {mode})",
            path = path.display(),
            mode = format!("{mode:o}")
        ));
    }
    Ok(())
}

fn is_policy_name(name: &str) -> bool {
    name.ends_with(".yml") || name.ends_with(".yaml")
}

fn emit_load_error(em: &mut Emitter, path: &Path, err: String) {
    let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("rules.yml");
    let id = format!("SCA-PARSE-{}", filename.replace('.', "-"));
    em.error(&id, Severity::Low, &tr!("could not load {path}", path = path.display())).with_detail(err);
}

fn emit_trust(em: &mut Emitter, id: &str, path: &Path, reason: String) {
    em.error(id, Severity::High, &tr!("untrusted rules path {path}", path = path.display())).with_detail(reason);
}

fn load_policy_path(path: &Path, seen: &mut HashSet<PathBuf>, ctx: &Context, em: &mut Emitter) {
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(key) {
        return;
    }
    match load_policy_file(path) {
        Ok(policy) => run_policy(&policy, ctx, em),
        Err(e) => emit_load_error(em, path, e),
    }
}

/// `true` si el documento tiene una clave `policy` (aunque esté entre comillas).
/// Un YAML inválido es un error: no se salta en silencio.
fn policy_document(text: &str) -> Result<bool, String> {
    match serde_norway::from_str::<serde_norway::Value>(text) {
        Ok(serde_norway::Value::Mapping(map)) => Ok(map.contains_key(&serde_norway::Value::String("policy".into()))),
        Ok(_) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// Contexto con la raíz en `/` para recorrer una ruta del host que el operador
/// pasó con `--rules-dir` (no vive dentro del sistema auditado de un fixture).
fn host_view(ctx: &Context) -> Context {
    let mut host = ctx.clone();
    host.fs_root = PathBuf::from("/");
    host
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(path)).unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Cada componente, desde el archivo hasta `/`, tiene que ser de root y no
/// escribible por otros. Si un padre lo es, se puede reemplazar el archivo
/// entre el stat y la lectura.
fn trust_chain(path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        trusted(ancestor)?;
        if ancestor == Path::new("/") {
            break;
        }
    }
    Ok(())
}

/// Abre la política sin seguir un enlace y lee ese mismo descriptor, después
/// de volver a comprobar dueño y modo sobre el fd.
fn read_dropin(path: &Path) -> Result<String, String> {
    trust_chain(path)?;
    let mut file = File::options().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            tr!("{path} is a symlink", path = path.display())
        } else {
            tr!("could not read {path}: {err}", path = path.display(), err = e)
        }
    })?;
    let meta = file.metadata().map_err(|e| tr!("could not stat {path}: {err}", path = path.display(), err = e))?;
    if meta.uid() != 0 {
        return Err(tr!("{path} is not owned by root", path = path.display()));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(tr!(
            "{path} is group or world writable (mode {mode})",
            path = path.display(),
            mode = format!("{mode:o}")
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| tr!("could not read {path}: {err}", path = path.display(), err = e))?;
    Ok(text)
}

fn load_text(path: &Path, text: &str, seen: &mut HashSet<PathBuf>, ctx: &Context, em: &mut Emitter) {
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(key) {
        return;
    }
    match policy_document(text) {
        Ok(true) => match load_policy_str(text) {
            Ok(policy) => run_policy(&policy, ctx, em),
            Err(e) => emit_load_error(em, path, e),
        },
        Ok(false) => {}
        Err(e) => emit_load_error(em, path, tr!("YAML error in {path}: {err}", path = path.display(), err = e)),
    }
}

fn load_discovered(nodes: Vec<Node>, require_trust: bool, seen: &mut HashSet<PathBuf>, ctx: &Context, em: &mut Emitter) {
    for node in nodes {
        if !is_policy_name(&node.name) || !node.file {
            if require_trust && is_policy_name(&node.name) && !node.file {
                let id = format!("SCA-TRUST-{}", node.name.replace('.', "-"));
                emit_trust(em, &id, Path::new(&node.logical), tr!("{path} is a symlink", path = node.logical));
            }
            continue;
        }
        if require_trust {
            let id = format!("SCA-TRUST-{}", node.name.replace('.', "-"));
            match read_dropin(&node.real) {
                Ok(text) => load_text(&node.real, &text, seen, ctx, em),
                Err(reason) => emit_trust(em, &id, Path::new(&node.logical), reason),
            }
        } else if let Ok(text) = fs::read_to_string(&node.real) {
            load_text(&node.real, &text, seen, ctx, em);
        } else {
            load_policy_path(&node.real, seen, ctx, em);
        }
    }
}

fn load_operator_path(path: &Path, seen: &mut HashSet<PathBuf>, ctx: &Context, em: &mut Emitter) {
    if path.is_dir() {
        let abs = fs::canonicalize(path).unwrap_or_else(|_| absolute(path));
        let Some(logical) = abs.to_str() else {
            emit_load_error(em, path, tr!("could not read {path}: {err}", path = path.display(), err = "not utf-8"));
            return;
        };
        match walk_tree(&host_view(ctx), logical) {
            Ok(nodes) => load_discovered(nodes, false, seen, ctx, em),
            Err(e) => {
                em.error("SCA-WALK", Severity::Medium, &tr!("could not load {path}", path = path.display())).with_detail(e);
            }
        }
    } else if path.is_file() {
        load_policy_path(path, seen, ctx, em);
    }
}

/// Ejecuta las políticas SCA del directorio del sistema y de `--rules-dir`.
pub fn run(ctx: &Context, em: &mut Emitter) {
    let mut seen = HashSet::new();
    let logical = "/etc/linaudit/rules.d";
    let real = ctx.path(logical);
    match fs::symlink_metadata(&real) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            emit_trust(em, "SCA-TRUST", Path::new(logical), tr!("could not stat {path}: {err}", path = logical, err = e));
        }
        Ok(_) => match trust_chain(&real) {
            Err(reason) => emit_trust(em, "SCA-TRUST", Path::new(logical), reason),
            Ok(()) => match walk_tree(ctx, logical) {
                Ok(nodes) => load_discovered(nodes, true, &mut seen, ctx, em),
                Err(e) => {
                    em.error("SCA-WALK", Severity::Medium, &tr!("could not load {path}", path = logical)).with_detail(e);
                }
            },
        },
    }
    for path in &ctx.rules_dirs {
        load_operator_path(path, &mut seen, ctx, em);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::fixture::Fixture;
    use crate::model::Status;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn euid() -> u32 {
        std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX)
    }

    fn results(fix: &Fixture, extra: &[PathBuf]) -> HashMap<String, crate::model::CheckResult> {
        let mut ctx = fix.ctx();
        ctx.rules_dirs = extra.to_vec();
        let mut em = Emitter::new("sca");
        run(&ctx, &mut em);
        em.into_results().into_iter().map(|r| (r.id.clone(), r)).collect()
    }

    #[test]
    fn test_parse_rules() {
        let r1 = ParsedRule::parse("c:systemctl is-enabled cups -> r:disabled|not-found", None).unwrap();
        assert!(!r1.negate);
        assert_eq!(r1.pattern, "disabled|not-found");
        match r1.target {
            RuleTarget::Command(cmd) => assert_eq!(cmd, "systemctl is-enabled cups"),
            _ => panic!("Expected command target"),
        }

        let r2 = ParsedRule::parse("not c:systemctl status cups -> r:Active: active", None).unwrap();
        assert!(r2.negate);

        let r3 = ParsedRule::parse("d:/etc/modprobe.d/ -> .conf -> r:^blacklist\\s+cramfs", None).unwrap();
        assert!(!r3.negate);
        match r3.target {
            RuleTarget::Directory { path, extensions } => {
                assert_eq!(path, PathBuf::from("/etc/modprobe.d/"));
                assert_eq!(extensions, vec![".conf"]);
            }
            _ => panic!("Expected directory target"),
        }
        assert!(r3.regex.is_match("blacklist cramfs"));
    }

    #[test]
    fn variable_expansion_is_longest_match_and_rejects_undefined() {
        let mut vars = HashMap::new();
        vars.insert("HOME".into(), "/home/a".into());
        vars.insert("HOMEDIR".into(), "/home/b".into());
        vars.insert("$sshd_file".into(), "/etc/ssh/sshd_config".into());

        let rule = ParsedRule::parse("f:$HOMEDIR/x -> r:.", Some(&vars)).unwrap();
        match rule.target {
            RuleTarget::File(p) => assert_eq!(p, PathBuf::from("/home/b/x")),
            _ => panic!("file"),
        }
        let ssh = ParsedRule::parse("f:$sshd_file -> r:.", Some(&vars)).unwrap();
        match ssh.target {
            RuleTarget::File(p) => assert_eq!(p, PathBuf::from("/etc/ssh/sshd_config")),
            _ => panic!("file"),
        }
        let err = ParsedRule::parse("f:$UNDEF/x -> r:.", Some(&vars)).unwrap_err();
        assert!(err.contains("UNDEF"), "{err}");
    }

    #[test]
    fn test_file_rule_evaluation() {
        let fix = Fixture::new();
        fix.file("/etc/test.env", "GITHUB_TOKEN=ghp_123456789012345678901234567890123456\n");
        let ctx = fix.ctx();

        let yaml = r#"
policy:
  id: "test-token"
  name: "Token Check"

checks:
  - id: 4001
    title: "No tokens"
    condition: none
    rules:
      - "d:/etc/ -> .env -> r:^GITHUB_TOKEN=ghp_[A-Za-z0-9]{36}$"
"#;
        let policy = load_policy_str(yaml).unwrap();
        let cmd_cache = CommandCache::new();
        let verdict = evaluate_check(&policy.checks[0], None, &ctx, &cmd_cache);
        match verdict {
            CheckVerdict::Fail { matched_files } => assert_eq!(matched_files.len(), 1),
            other => panic!("expected fail, got {other:?}"),
        }
    }

    #[test]
    fn extension_token_matches_the_real_extension_only() {
        let fix = Fixture::new();
        fix.file("/etc/modprobe.d/cramfs.conf", "blacklist cramfs\n")
            .file("/etc/modprobe.d/sshd_config", "blacklist cramfs\n")
            .file("/etc/modprobe.d/conf.bak", "blacklist cramfs\n");
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        for token in [r"\.conf$", ".conf", "conf", r"r:.*\.conf"] {
            let check = check_with(
                "none",
                &[format!("d:/etc/modprobe.d/ -> {token} -> r:blacklist")],
            );
            match evaluate_check(&check, None, &ctx, &cache) {
                CheckVerdict::Fail { matched_files } => {
                    assert_eq!(matched_files.len(), 1, "{token}: {matched_files:?}");
                    assert!(matched_files[0].ends_with("cramfs.conf"), "{token}");
                }
                other => panic!("{token}: {other:?}"),
            }
        }
    }

    #[test]
    fn parse_failure_and_unknown_condition_are_errors() {
        let fix = Fixture::new();
        fix.file("/etc/secret", "TOKEN\n");
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        let bad = check_with("none", &["this is not a rule"]);
        match evaluate_check(&bad, None, &ctx, &cache) {
            CheckVerdict::Error { detail } => assert!(detail.contains("->"), "{detail}"),
            other => panic!("a broken rule must not pass: {other:?}"),
        }
        // Trailing space is `none`, so the token is a finding. Falling through to
        // `all` would pass, because the only rule matched.
        let spaced = check_with("none ", &["f:/etc/secret -> r:TOKEN"]);
        assert!(matches!(evaluate_check(&spaced, None, &ctx, &cache), CheckVerdict::Fail { .. }));
        let typo = check_with("nones", &["f:/etc/secret -> r:TOKEN"]);
        match evaluate_check(&typo, None, &ctx, &cache) {
            CheckVerdict::Error { detail } => assert!(detail.contains("nones"), "{detail}"),
            other => panic!("unknown condition must not pass: {other:?}"),
        }
        let absent = check_with_optional(None, &["f:/etc/missing -> r:TOKEN"]);
        assert!(matches!(evaluate_check(&absent, None, &ctx, &cache), CheckVerdict::Fail { .. }));
    }

    #[test]
    fn unreadable_file_is_not_a_clean_miss() {
        let fix = Fixture::new();
        fix.dir("/etc/private");
        fix.file("/etc/private/secret.conf", "TOKEN\n");
        fix.mode("/etc/private", 0o000);
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        let check = check_with("none", &["d:/etc/private -> .conf -> r:TOKEN"]);
        let verdict = evaluate_check(&check, None, &ctx, &cache);
        if euid() == 0 {
            assert!(matches!(verdict, CheckVerdict::Fail { .. }), "{verdict:?}");
        } else {
            assert!(matches!(verdict, CheckVerdict::Error { .. }), "{verdict:?}");
        }
        fix.mode("/etc/private", 0o755);
    }

    #[test]
    fn directory_walk_does_not_follow_symlinks() {
        let fix = Fixture::new();
        fix.dir("/etc/tree").file("/etc/hidden/secret.conf", "TOKEN\n");
        let tree = fix.root().join("etc/tree");
        symlink(fix.root().join("etc/hidden"), tree.join("link")).unwrap();
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        let check = check_with("none", &["d:/etc/tree -> .conf -> r:TOKEN"]);
        let started = Instant::now();
        let verdict = evaluate_check(&check, None, &ctx, &cache);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(verdict, CheckVerdict::Pass);

        symlink(tree.clone(), tree.join("loop")).unwrap();
        let started = Instant::now();
        let again = evaluate_check(&check, None, &ctx, &cache);
        assert!(started.elapsed() < Duration::from_secs(2), "symlink loop must not hang");
        assert_eq!(again, CheckVerdict::Pass);
    }

    #[test]
    fn quote_in_a_comment_does_not_corrupt_a_later_regex() {
        let yaml = r#"
# a " quote used to desync the whole-file escape rewrite
policy:
  id: "t"
  name: "t"
checks:
  - id: 1
    title: "blacklist"
    rules:
      - 'f:/etc/x -> r:^blacklist\s+cramfs'
"#;
        let policy = load_policy_str(yaml).unwrap();
        let rule = ParsedRule::parse(&policy.checks[0].rules[0], None).unwrap();
        assert!(rule.regex.is_match("blacklist cramfs"));
        assert!(!rule.regex.is_match(r"blacklist\s+cramfs"));
    }

    #[test]
    fn default_dropin_requires_root_ownership() {
        let fix = Fixture::new();
        fix.file(
            "/etc/linaudit/rules.d/bad.yml",
            "policy:\n  id: t\nchecks:\n  - id: 1\n    title: loaded\n    rules:\n      - \"f:/etc/marker -> r:ok\"\n",
        );
        fix.file("/etc/marker", "ok\n");
        if euid() == 0 {
            fix.mode("/etc/linaudit/rules.d/bad.yml", 0o666);
        }
        let got = results(&fix, &[]);
        assert!(got.keys().any(|k| k.starts_with("SCA-TRUST")), "{got:?}");
        assert!(!got.keys().any(|k| k == "SCA-1" || k == "SCA-t-1"), "untrusted policy must not run: {got:?}");
    }

    #[test]
    fn operator_rules_path_is_not_ownership_checked() {
        let fix = Fixture::new();
        fix.file("/etc/marker", "ok\n");
        fix.file(
            "/opt/rules/ok.yml",
            "policy:\n  id: t\nchecks:\n  - id: 7\n    title: loaded\n    rules:\n      - \"f:/etc/marker -> r:^ok$\"\n",
        );
        let host = fix.root().join("opt/rules");
        let got = results(&fix, &[host]);
        assert!(!got.keys().any(|k| k.starts_with("SCA-TRUST")));
        assert_eq!(got["SCA-t-7"].status, Status::Pass);
    }

    #[test]
    fn bundled_policy_fixtures_parse() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let cups = load_policy_file(&root.join("cups_check.yml")).unwrap();
        assert_eq!(cups.policy.id, "test-cups");
        assert_eq!(cups.checks.len(), 1);
        assert_eq!(cups.checks[0].id, CheckId::Int(2001));
        assert_eq!(cups.checks[0].rules.len(), 2);

        let modprobe = load_policy_file(&root.join("modprobe_check.yml")).unwrap();
        assert_eq!(modprobe.policy.id, "test-modprobe");
        assert_eq!(modprobe.checks.len(), 1);
        assert_eq!(modprobe.checks[0].id, CheckId::Int(3022));
        assert_eq!(modprobe.checks[0].rules.len(), 3);

        let tokens = load_policy_file(&root.join("github_tokens.yml")).unwrap();
        assert_eq!(tokens.policy.id, "test-github-tokens");
        assert_eq!(tokens.checks.len(), 1);
        assert_eq!(tokens.checks[0].id, CheckId::Int(4001));
        assert_eq!(tokens.checks[0].rules.len(), 4);
    }

    #[test]
    fn sample_policy_passes_a_hardened_host() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../etc/rules.d/sample_hardening.yml.sample");
        let policy = load_policy_file(&path).unwrap();
        assert_eq!(policy.checks[0].condition.as_deref(), Some("all"));
        let rule = ParsedRule::parse(&policy.checks[0].rules[2], None).unwrap();
        assert!(rule.regex.is_match("blacklist cramfs"), "{}", rule.pattern);
    }

    #[test]
    fn regex_keeps_an_arrow_inside_the_pattern() {
        let rule = ParsedRule::parse("f:/etc/x -> r:^a->b$", None).unwrap();
        assert_eq!(rule.pattern, "^a->b$");
        assert!(rule.regex.is_match("a->b"));
        let dir = ParsedRule::parse("d:/etc/modprobe.d -> r:.*\\.conf -> r:^a->b$", None).unwrap();
        assert_eq!(dir.pattern, "^a->b$");
        match dir.target {
            RuleTarget::Directory { extensions, .. } => assert_eq!(extensions, vec!["r:.*\\.conf"]),
            _ => panic!("directory"),
        }
    }

    #[test]
    fn empty_rules_follow_the_condition() {
        let fix = Fixture::new();
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        assert!(matches!(evaluate_check(&check_with("all", &[] as &[&str]), None, &ctx, &cache), CheckVerdict::Pass));
        assert!(matches!(evaluate_check(&check_with("none", &[] as &[&str]), None, &ctx, &cache), CheckVerdict::Pass));
        assert!(matches!(evaluate_check(&check_with("any", &[] as &[&str]), None, &ctx, &cache), CheckVerdict::Fail { .. }));
        match evaluate_check(&check_with("nope", &[] as &[&str]), None, &ctx, &cache) {
            CheckVerdict::Error { detail } => assert!(detail.contains("nope"), "{detail}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unreadable_parent_is_not_a_missing_directory() {
        let fix = Fixture::new();
        fix.dir("/etc/locked");
        fix.mode("/etc/locked", 0o000);
        let ctx = fix.ctx();
        let cache = CommandCache::new();
        let check = check_with("none", &["d:/etc/locked/child -> .conf -> r:TOKEN"]);
        let verdict = evaluate_check(&check, None, &ctx, &cache);
        if euid() == 0 {
            assert!(matches!(verdict, CheckVerdict::Pass), "{verdict:?}");
        } else {
            assert!(matches!(verdict, CheckVerdict::Error { .. }), "{verdict:?}");
        }
        fix.mode("/etc/locked", 0o755);

        fix.dir("/etc/tree/private");
        fix.file("/etc/tree/private/s.conf", "TOKEN\n");
        fix.mode("/etc/tree/private", 0o000);
        let nested = check_with("none", &["d:/etc/tree -> .conf -> r:TOKEN"]);
        let verdict = evaluate_check(&nested, None, &ctx, &cache);
        if euid() == 0 {
            assert!(matches!(verdict, CheckVerdict::Fail { .. }), "{verdict:?}");
        } else {
            assert!(matches!(verdict, CheckVerdict::Error { .. }), "{verdict:?}");
        }
        fix.mode("/etc/tree/private", 0o755);
    }

    #[test]
    fn quoted_policy_key_is_loaded() {
        let fix = Fixture::new();
        fix.file("/etc/marker", "ok\n");
        fix.file(
            "/opt/rules/quoted.yml",
            "\"policy\":\n  id: q\nchecks:\n  - id: 3\n    title: loaded\n    rules:\n      - \"f:/etc/marker -> r:^ok$\"\n",
        );
        let got = results(&fix, &[fix.root().join("opt/rules")]);
        assert_eq!(got["SCA-q-3"].status, Status::Pass, "{got:?}");
    }

    #[test]
    fn a_missing_command_is_not_a_negated_pass() {
        let ctx = Context::new(crate::system::OsInfo::parse("ID=debian\n"), true, true);
        let cache = CommandCache::new();
        let missing = check_with("all", &["not c:/definitely/not-installed-linaudit -> r:Active: active"]);
        assert!(matches!(evaluate_check(&missing, None, &ctx, &cache), CheckVerdict::Error { .. }));
        let failed = check_with("all", &["c:false -> r:zzz"]);
        assert!(matches!(evaluate_check(&failed, None, &ctx, &cache), CheckVerdict::Fail { .. }));
    }

    fn check_with(condition: &str, rules: &[impl AsRef<str>]) -> ScaCheck {
        check_with_optional(Some(condition), rules)
    }

    fn check_with_optional(condition: Option<&str>, rules: &[impl AsRef<str>]) -> ScaCheck {
        ScaCheck {
            id: CheckId::Int(1),
            title: "t".into(),
            description: None,
            rationale: None,
            remediation: None,
            severity: None,
            condition: condition.map(str::to_string),
            rules: rules.iter().map(|r| r.as_ref().to_string()).collect(),
            compliance: None,
            references: None,
        }
    }
}
