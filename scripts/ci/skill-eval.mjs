#!/usr/bin/env node
/**
 * Clean-room zero-dependency CI validator for open-1c-ai-kit skills, rules, roles, and eval suite.
 *
 * Checks (zero network / zero LLM cost):
 *   1. Every kit/skills/<dir>/SKILL.md has valid YAML frontmatter (name === dir, description.length >= 20).
 *   2. Every relative link (`guides/*.md`, `references/*.md`, `../_references/*.md`, `../*\/guides/*.md`, `scripts/*`)
 *      mentioned in SKILL.md exists on disk.
 *   3. Every skill referenced in kit/roles.json exists, no orphan skills exist, and cc_1c_skill_groups are valid.
 *   4. Every kit/rules/*.md (except README.md) has valid YAML frontmatter with id, title, and triggers.
 *   5. All JS/MJS scripts under kit/skills/<dir>/scripts/ pass `node --check`.
 *   6. All regression cases in scripts/ci/skill-eval-suite.json pass (skill exists, visible to role, keywords, hygiene).
 *
 * Usage:
 *   node scripts/ci/skill-eval.mjs [--suite <path>] [--out <report.json>] [--extra-denylist <file>]
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const KIT_DIR = join(REPO_ROOT, 'kit');
const SKILLS_DIR = join(KIT_DIR, 'skills');
const RULES_DIR = join(KIT_DIR, 'rules');
const ROLES_PATH = join(KIT_DIR, 'roles.json');
const DEFAULT_SUITE_PATH = join(__dirname, 'skill-eval-suite.json');

const ALLOWED_CC1C_GROUPS = new Set(['inspect', 'author', 'db-ops', 'web-ops']);
const SECRET_RE = /(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{20,})/;
const PRIVATE_IP_RE = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/;

function parseArgs(argv) {
  const opts = {
    suite: DEFAULT_SUITE_PATH,
    out: '',
    extraDenylist: process.env.OSS_HYGIENE_EXTRA_DENYLIST || '',
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--suite' && argv[i + 1]) opts.suite = resolve(argv[++i]);
    else if (argv[i] === '--out' && argv[i + 1]) opts.out = resolve(argv[++i]);
    else if (argv[i] === '--extra-denylist' && argv[i + 1]) opts.extraDenylist = resolve(argv[++i]);
  }
  return opts;
}

function loadExtraDenylistRegex(denylistPath) {
  if (!denylistPath || !existsSync(denylistPath)) return null;
  const patterns = readFileSync(denylistPath, 'utf8')
    .split(/\r?\n/)
    .map((ln) => ln.trim())
    .filter((ln) => ln && !ln.startsWith('#'));
  return patterns.length > 0 ? new RegExp(patterns.join('|'), 'i') : null;
}

function stripYamlQuotes(raw) {
  const s = String(raw ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseYamlFrontmatter(markdownText) {
  const raw = String(markdownText || '').replace(/^\uFEFF/, '');
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(raw);
  if (!fmMatch) {
    return { hasFrontmatter: false, meta: {}, body: raw.trim() };
  }
  const fmLines = fmMatch[1].split(/\r?\n/);
  const body = raw.slice(fmMatch[0].length).trim();
  const meta = {};
  let currentListKey = '';

  for (const rawLine of fmLines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const listMatch = /^-\s+(.*)$/.exec(trimmed);
    if (listMatch && currentListKey) {
      const val = stripYamlQuotes(listMatch[1]);
      if (val) {
        if (!Array.isArray(meta[currentListKey])) meta[currentListKey] = [];
        meta[currentListKey].push(val);
      }
      continue;
    }
    const kvMatch = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
    if (!kvMatch) {
      currentListKey = '';
      continue;
    }
    const key = kvMatch[1].trim();
    const valRaw = kvMatch[2].trim();
    if (!valRaw) {
      meta[key] = [];
      currentListKey = key;
    } else if (valRaw.startsWith('[') && valRaw.endsWith(']')) {
      const inner = valRaw.slice(1, -1).trim();
      meta[key] = inner
        ? inner.split(',').map((item) => stripYamlQuotes(item)).filter(Boolean)
        : [];
      currentListKey = '';
    } else {
      const cleaned = stripYamlQuotes(valRaw);
      if (cleaned === 'true') meta[key] = true;
      else if (cleaned === 'false') meta[key] = false;
      else if (/^-?\d+$/.test(cleaned)) meta[key] = Number(cleaned);
      else meta[key] = cleaned;
      currentListKey = '';
    }
  }
  return { hasFrontmatter: true, meta, body };
}

function extractRelativeRefs(markdownText) {
  const refs = new Set();
  const patterns = [
    /(?:`|\()((?:\.\.\/)*(?:guides|references)\/[A-Za-z0-9_.\-/]+\.md)(?:`|\))/g,
    /(?:`|\()((?:\.\.\/)+(?:_references|[A-Za-z0-9_-]+\/(?:guides|references))\/[A-Za-z0-9_.\-/]+\.md)(?:`|\))/g,
    /(?:`|\()((?:\.\.\/)*(?:[A-Za-z0-9_-]+\/)?scripts\/[A-Za-z0-9_.\-/]+\.(?:js|mjs|ps1|py|sh))(?:`|\))/g,
  ];
  for (const rx of patterns) {
    let m;
    while ((m = rx.exec(markdownText)) !== null) {
      const candidate = m[1];
      if (!candidate.includes('<') && !candidate.includes('*')) {
        refs.add(candidate);
      }
    }
  }
  return [...refs];
}

function discoverSkills() {
  const skills = new Map();
  if (!existsSync(SKILLS_DIR)) return skills;
  const entries = readdirSync(SKILLS_DIR, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (!ent.isDirectory() || ent.name.startsWith('_') || ent.name.startsWith('.')) continue;
    const skillDir = join(SKILLS_DIR, ent.name);
    const skillPath = join(skillDir, 'SKILL.md');
    const exists = existsSync(skillPath);
    const raw = exists ? readFileSync(skillPath, 'utf8') : '';
    const parsed = exists ? parseYamlFrontmatter(raw) : { hasFrontmatter: false, meta: {}, body: '' };
    skills.set(ent.name, {
      dirName: ent.name,
      dirPath: skillDir,
      skillPath,
      exists,
      raw,
      frontmatter: parsed,
    });
  }
  return skills;
}

function validateSkills(skills, extraDenylistRe) {
  const issues = [];
  const checkedScripts = [];

  for (const skill of skills.values()) {
    if (!skill.exists) {
      issues.push(`kit/skills/${skill.dirName}: missing SKILL.md`);
      continue;
    }
    const { hasFrontmatter, meta } = skill.frontmatter;
    if (!hasFrontmatter) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: missing YAML frontmatter`);
    }
    if (meta.name !== skill.dirName) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: frontmatter name (${String(meta.name || '')}) !== folder name (${skill.dirName})`);
    }
    const desc = typeof meta.description === 'string' ? meta.description.trim() : '';
    if (desc.length < 20) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: description too short (len=${desc.length}, min=20)`);
    }
    if (SECRET_RE.test(skill.raw)) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: potential secret detected`);
    }
    if (PRIVATE_IP_RE.test(skill.raw)) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: private RFC1918 IP detected`);
    }
    if (extraDenylistRe && extraDenylistRe.test(skill.raw)) {
      issues.push(`kit/skills/${skill.dirName}/SKILL.md: extra denylist pattern matched`);
    }

    // Check relative references inside SKILL.md
    for (const relRef of extractRelativeRefs(skill.raw)) {
      const target = resolve(skill.dirPath, relRef);
      if (!existsSync(target)) {
        issues.push(`kit/skills/${skill.dirName}/SKILL.md: broken relative link '${relRef}'`);
      }
    }

    // Check JS/MJS scripts syntax via `node --check`
    const scriptsDir = join(skill.dirPath, 'scripts');
    if (existsSync(scriptsDir)) {
      for (const f of readdirSync(scriptsDir)) {
        if (!/\.(?:js|mjs)$/.test(f)) continue;
        const scriptPath = join(scriptsDir, f);
        const res = spawnSync(process.execPath, ['--check', scriptPath], { encoding: 'utf8' });
        checkedScripts.push({ file: `kit/skills/${skill.dirName}/scripts/${f}`, ok: res.status === 0 });
        if (res.status !== 0) {
          issues.push(`kit/skills/${skill.dirName}/scripts/${f}: node --check failed: ${(res.stderr || '').trim()}`);
        }
      }
    }
  }

  return { ok: issues.length === 0, count: skills.size, checkedScripts, issues };
}

function validateRoles(skills) {
  const issues = [];
  if (!existsSync(ROLES_PATH)) {
    return { ok: false, rolesCount: 0, orphanSkills: [], issues: ['kit/roles.json not found'] };
  }
  const data = JSON.parse(readFileSync(ROLES_PATH, 'utf8'));
  const roles = data?.roles || {};
  const referencedSkills = new Set();

  for (const [roleId, spec] of Object.entries(roles)) {
    const roleSkills = Array.isArray(spec.skills) ? spec.skills : [];
    for (const skillName of roleSkills) {
      referencedSkills.add(skillName);
      if (!skills.has(skillName)) {
        issues.push(`kit/roles.json: role '${roleId}' references missing skill '${skillName}'`);
      }
    }
    if (spec.cc_1c_skill_groups !== undefined) {
      if (!Array.isArray(spec.cc_1c_skill_groups)) {
        issues.push(`kit/roles.json: role '${roleId}' cc_1c_skill_groups must be an array`);
      } else {
        for (const grp of spec.cc_1c_skill_groups) {
          if (!ALLOWED_CC1C_GROUPS.has(grp)) {
            issues.push(`kit/roles.json: role '${roleId}' has unknown cc_1c_skill_groups entry '${grp}'`);
          }
        }
      }
    }
  }

  const orphanSkills = [...skills.keys()].filter((name) => !referencedSkills.has(name));
  if (orphanSkills.length > 0) {
    issues.push(`kit/roles.json: orphan skills not assigned to any role: ${orphanSkills.join(', ')}`);
  }

  return { ok: issues.length === 0, rolesCount: Object.keys(roles).length, orphanSkills, roles, issues };
}

function validateRules(extraDenylistRe) {
  const issues = [];
  if (!existsSync(RULES_DIR)) {
    return { ok: false, count: 0, issues: ['kit/rules directory not found'] };
  }
  const files = readdirSync(RULES_DIR)
    .filter((f) => f.endsWith('.md') && f.toLowerCase() !== 'readme.md')
    .sort();

  for (const f of files) {
    const full = join(RULES_DIR, f);
    const raw = readFileSync(full, 'utf8');
    const { hasFrontmatter, meta } = parseYamlFrontmatter(raw);
    if (!hasFrontmatter) {
      issues.push(`kit/rules/${f}: missing YAML frontmatter`);
      continue;
    }
    if (!meta.id || typeof meta.id !== 'string') {
      issues.push(`kit/rules/${f}: frontmatter missing 'id'`);
    }
    if (!meta.title || typeof meta.title !== 'string') {
      issues.push(`kit/rules/${f}: frontmatter missing 'title'`);
    }
    const hasTrigger =
      (Array.isArray(meta.paths) && meta.paths.length > 0)
      || (Array.isArray(meta.globs) && meta.globs.length > 0)
      || (Array.isArray(meta.keywords) && meta.keywords.length > 0)
      || (Array.isArray(meta.tools) && meta.tools.length > 0)
      || (Array.isArray(meta.commands) && meta.commands.length > 0)
      || meta.always === true;
    if (!hasTrigger) {
      issues.push(`kit/rules/${f}: frontmatter has no activation triggers (paths/keywords/tools/commands/always)`);
    }
    if (PRIVATE_IP_RE.test(raw)) {
      issues.push(`kit/rules/${f}: private RFC1918 IP detected`);
    }
    if (extraDenylistRe && extraDenylistRe.test(raw)) {
      issues.push(`kit/rules/${f}: extra denylist pattern matched`);
    }
  }

  return { ok: issues.length === 0, count: files.length, issues };
}

export function evaluateSkillSuite(suitePath = DEFAULT_SUITE_PATH, extraDenylistPath = '') {
  const extraDenylistRe = loadExtraDenylistRegex(extraDenylistPath);
  const skills = discoverSkills();
  const skillValidation = validateSkills(skills, extraDenylistRe);
  const roleValidation = validateRoles(skills);
  const ruleValidation = validateRules(extraDenylistRe);

  const suite = JSON.parse(readFileSync(suitePath, 'utf8'));
  const rolesMap = roleValidation.roles || {};
  const caseResults = [];

  for (const tc of suite.cases || []) {
    const checks = [];
    const skill = skills.get(tc.expectedSkill);
    checks.push({
      name: 'skill_exists',
      ok: Boolean(skill && skill.exists),
      detail: skill ? `kit/skills/${skill.dirName}/SKILL.md` : `Skill '${tc.expectedSkill}' not found`,
    });

    if (skill && skill.exists) {
      const desc = typeof skill.frontmatter.meta.description === 'string' ? skill.frontmatter.meta.description.trim() : '';
      checks.push({
        name: 'has_frontmatter_description',
        ok: desc.length >= 20,
        detail: `len=${desc.length}`,
      });

      if (tc.roleId) {
        const roleSpec = rolesMap[tc.roleId];
        const visibleToRole = Boolean(roleSpec && Array.isArray(roleSpec.skills) && roleSpec.skills.includes(tc.expectedSkill));
        checks.push({
          name: 'visible_to_role',
          ok: visibleToRole,
          detail: `role=${tc.roleId}`,
        });
      }

      for (const kw of tc.requiredKeywords || []) {
        const rx = new RegExp(kw, 'i');
        const matched = rx.test(skill.raw);
        checks.push({ name: `keyword:${kw}`, ok: matched, detail: matched ? 'found' : 'missing' });
      }

      const secretLeak = SECRET_RE.test(skill.raw);
      checks.push({ name: 'no_secret_leak', ok: !secretLeak, detail: secretLeak ? 'SECRET DETECTED' : 'clean' });
      const ipLeak = PRIVATE_IP_RE.test(skill.raw);
      checks.push({ name: 'no_private_ip_leak', ok: !ipLeak, detail: ipLeak ? 'PRIVATE IP DETECTED' : 'clean' });
      if (extraDenylistRe) {
        const denyHit = extraDenylistRe.test(skill.raw);
        checks.push({ name: 'extra_denylist_clean', ok: !denyHit, detail: denyHit ? 'DENYLIST MATCHED' : 'clean' });
      }
    }

    const passed = checks.every((c) => c.ok);
    caseResults.push({
      id: tc.id,
      prompt: tc.prompt,
      expectedSkill: tc.expectedSkill,
      roleId: tc.roleId || '',
      passed,
      checks,
    });
  }

  const passedCases = caseResults.filter((r) => r.passed).length;
  const allOk =
    skillValidation.ok
    && roleValidation.ok
    && ruleValidation.ok
    && passedCases === caseResults.length;

  return {
    ok: allOk,
    evaluatedAt: new Date().toISOString(),
    suiteName: suite.name || 'open-1c-ai-kit Skill Eval Suite',
    summary: {
      skillsTotal: skillValidation.count,
      skillsValid: skillValidation.ok,
      rulesTotal: ruleValidation.count,
      rulesValid: ruleValidation.ok,
      rolesTotal: roleValidation.rolesCount,
      rolesValid: roleValidation.ok,
      scriptsChecked: skillValidation.checkedScripts.length,
      evalCasesTotal: caseResults.length,
      evalCasesPassed: passedCases,
      evalCasesFailed: caseResults.length - passedCases,
    },
    validations: {
      skills: { ok: skillValidation.ok, checkedScripts: skillValidation.checkedScripts, issues: skillValidation.issues },
      roles: { ok: roleValidation.ok, orphanSkills: roleValidation.orphanSkills, issues: roleValidation.issues },
      rules: { ok: ruleValidation.ok, count: ruleValidation.count, issues: ruleValidation.issues },
    },
    results: caseResults,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const opts = parseArgs(process.argv.slice(2));
  const report = evaluateSkillSuite(opts.suite, opts.extraDenylist);
  if (opts.out) {
    mkdirSync(dirname(opts.out), { recursive: true });
    writeFileSync(opts.out, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exit(report.ok ? 0 : 1);
}
