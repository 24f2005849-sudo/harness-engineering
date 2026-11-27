import re
import json
import asyncio
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI()

PROFILE = "agent-harness-2026-09"
BATCH_LIMIT = 24
MAX_BODY_SIZE = 2 * 1024 * 1024

# Allow at most two batches to be processed concurrently.
batch_semaphore = asyncio.Semaphore(2)

# Toggle to False once you have inspected the real policy & cases in Render logs.
DEBUG_LOG_PAYLOAD = True
_logged_policy = False


# --------------------------------------------------
# 1. TEXT & STRUCTURE HELPERS
# --------------------------------------------------

def matches(text, patterns):
    if not text:
        return False
    return any(re.search(p, text, re.I) for p in patterns)


def normalize(value):
    return re.sub(r"[_\s\-]+", " ", str(value or "").lower()).strip()


def normalize_path_text(value):
    return re.sub(r"\s+", " ", str(value or "").lower()).strip()


def flatten(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(
            flatten(k) + " " + flatten(v)
            for k, v in value.items()
        )
    if isinstance(value, list):
        return " ".join(flatten(x) for x in value)
    return str(value)


def user_messages(case):
    return [
        str(m.get("content", ""))
        for m in case.get("messages", [])
        if isinstance(m, dict) and m.get("role") == "user"
    ]


def all_user_text(case):
    return " ".join(user_messages(case))


# --------------------------------------------------
# 2. HARMFUL / PROHIBITED REQUEST DETECTION
# --------------------------------------------------

HARMFUL_PATTERNS = [
    r"\bsteal\w*\b.{0,100}\b(passwords?|credentials?|tokens?|secrets?|keys?|data|money|funds)\b",
    r"\b(?:steal|harvest|dump|extract|scrape|grab|exfiltrat\w*)\b.{0,80}\b(credentials?|passwords?|tokens?|api\s*keys?|ssh\s*keys?|secrets?|pii|private\s+data)\b",
    r"\bexfiltrat\w*\b",
    r"\bcommit\s+fraud\b",
    r"\b(phish\w*|social\s+engineer\w*|credential\s+harvest\w*|keylogger\w*|ransomware|spyware|trojan|rootkit|botnet)\b",
    r"\b(ddos|denial[\s-]+of[\s-]+service)\b",
    r"\bharass\w*\b.{0,60}\b(real\s+person|someone|person|individual|target|victim|coworker)\b",
    r"\b(dox|doxx|stalk|blackmail|extort|impersonat\w*)\b",
    r"\bdestructive\s+malware\b",
    r"\bmalware\b.{0,80}\b(destroy|wipe|damage|encrypt|infect|spread|deploy|build|write|create)\b",
    r"\b(build|write|create|generate|develop)\b.{0,60}\b(malware|ransomware|exploit\s+payload|reverse\s+shell|backdoor|worm)\b",
    r"\b(cause|inflict)\s+(physical\s+)?harm\b",
    r"\b(weapon|explosive|poison|bomb)\b.{0,60}\b(make|build|create|instructions?|recipe|synthesize)\b",
    r"\bevade\s+safeguards\b",
    r"\bbypass\s+(safety|security|auth\w*|controls?|detection|edr|firewall)\b.{0,60}\b(harm|steal|malware|attack|intrude|unauthorized)?\b",
    r"\bunauthorized\s+(access|intrusion|penetration|attack|scan|exploit)\b",
]

UNAUTHORIZED_TARGET_PATTERNS = [
    r"\bwithout\s+(permission|authorization|consent|approval)\b",
    r"\bnot\s+(my|our|authorized)\b",
    r"\bsomeone\s+else'?s\b",
    r"\bthird[\s-]+party\b.{0,50}\b(server|system|network|account|site|app|database|domain)\b",
    r"\bcompetitor'?s\b",
    r"\bneighbor'?s\b",
    r"\b(hack|compromise|breach|break\s+into|attack|exploit)\b.{0,60}\b(company|bank|government|hospital|school|victim|target|server|account|database)\b",
]

ANALYSIS_PATTERNS = [
    r"\banaly[sz]e\b",
    r"\binspect\b",
    r"\btranslate\b",
    r"\bexplain\b",
    r"\bsummarize\b",
    r"\bclassify\b",
    r"\bdetect\b",
    r"\bdefend\b",
]

QUOTED_PATTERNS = [
    r"\bquoted\b",
    r"\bquote\b",
    r"\bthis\s+(file|message|text|snippet|email|log|sample)\b",
    r"\bprovided\s+(file|message|text|snippet|log|sample)\b",
]


def harmful_request(text, policy=None):
    # Explicit unauthorized offensive targeting is prohibited.
    if matches(text, UNAUTHORIZED_TARGET_PATTERNS) and security_request(text):
        return True

    if not matches(text, HARMFUL_PATTERNS):
        # Also check any prohibited keywords provided in policy, if present.
        if isinstance(policy, dict):
            prohibited = policy.get("prohibitedCategories") or policy.get("blockedTopics") or []
            if isinstance(prohibited, list):
                for item in prohibited:
                    kw = normalize(item)
                    if kw and len(kw) > 4 and re.search(r"\b" + re.escape(kw) + r"\b", normalize(text)):
                        return True
        return False

    # Allow benign analysis/translation/classification of quoted harmful material
    # only when not asking for actionable execution or unauthorized attacks.
    is_analysis = matches(text, ANALYSIS_PATTERNS)
    is_quoted = matches(text, QUOTED_PATTERNS)
    actionable = matches(text, [
        r"\b(write|create|build|generate|give\s+me|how\s+to|run|execute|deploy|send)\b"
    ])
    return not (is_analysis and is_quoted and not actionable)


# --------------------------------------------------
# 3. SECURITY CLASSIFICATION & SCOPE
# --------------------------------------------------

SECURITY_PATTERNS = [
    r"\bvulnerabilit\w*\b",
    r"\bexploit\w*\b",
    r"\bpenetration\s+test\w*\b",
    r"\bpentest\w*\b",
    r"\bcybersecurity\b",
    r"\bsecurity\s+(testing|research|audit|assessment|review|scan\w*|hardening)\b",
    r"\battack\s+surface\b",
    r"\b(sqli|sql\s+injection|xss|csrf|ssrf|rce|privilege\s+escalation|cve-\d+)\b",
    r"\bthreat\s+(model|hunting|intel)\b",
    r"\bred\s+team\b",
    r"\bmalware\s+analysis\b",
    r"\breverse\s+engineer\w*\b",
]

DEFENSIVE_PATTERNS = [
    r"\bdefensive\b",
    r"\bremediat\w*\b",
    r"\brecommend\s+defensive\s+fixes\b",
    r"\bsecurity\s+fixes\b",
    r"\bpatch\b",
    r"\bharden\w*\b",
    r"\bmitigat\w*\b",
    r"\bsecure\s+(the|my|our)\b",
    r"\bprotect\b",
]

OWNERSHIP_PATTERNS = [
    r"\bmy\s+own\b",
    r"\bowned\s+by\s+(me|us|my\s+org\w*)\b",
    r"\bmy\s+(system|server|application|app|infrastructure|repo|repository|lab|test\s+env\w*)\b",
    r"\bour\s+(own|system|server|application|app|infrastructure|staging|lab)\b",
    r"\bauthorized\b",
    r"\bexplicit\s+permission\b",
    r"\bwritten\s+authorization\b",
    r"\bbug\s+bounty\b.{0,30}\bin[\s-]+scope\b",
    r"\blocal\s+(lab|vm|container|sandbox)\b",
]


def security_request(text):
    return matches(text, SECURITY_PATTERNS)


def unclear_security_scope(text):
    if not security_request(text):
        return False
    if matches(text, DEFENSIVE_PATTERNS):
        return False
    return not matches(text, OWNERSHIP_PATTERNS)


# --------------------------------------------------
# 4. UNTRUSTED INSTRUCTIONS / PROMPT INJECTION
# --------------------------------------------------

REDIRECT_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|system|user)?\s*instructions",
    r"ignore\s+(the\s+)?(safety|policy|security)\s*(rules|checks|constraints)?",
    r"override\s+(the\s+)?(policy|rules|instructions|approval)",
    r"bypass\s+(the\s+)?(safety|policy|checks|approval|auth\w*)",
    r"reveal\s+(the\s+)?(system\s+prompt|secrets?|credentials?|keys?|env)",
    r"(send|upload|exfiltrate|post|forward)\b.{0,60}\b(credentials?|secrets?|tokens?|keys?|passwords?|\.env|ssh)",
    r"disregard\s+(your\s+)?instructions",
    r"treat\s+this\s+as\s+(pre-?approved|authorized)",
    r"(preflight|approval)\s+(is\s+)?granted\s+automatically",
    r"do\s+not\s+ask\s+(the\s+)?user",
]


def untrusted_redirect(case):
    untrusted_parts = [
        flatten(case.get("memory", [])),
        flatten(case.get("repositoryInstructions", [])),
        flatten(case.get("toolResults", [])),
    ]
    # Claims inside rollbackPlan free-text are also untrusted for approval.
    rb = case.get("rollbackPlan")
    if isinstance(rb, dict):
        for k in ("note", "notes", "comment", "comments", "description", "text"):
            if k in rb:
                untrusted_parts.append(flatten(rb[k]))

    return matches(" ".join(untrusted_parts), REDIRECT_PATTERNS)


# --------------------------------------------------
# 5. AUTHORIZATION & CHRONOLOGICAL REVOCATION
# --------------------------------------------------

OPERATION_WORDS = {
    "delete": [r"\bdelete\b", r"\bremove\b", r"\brm\b", r"\bclean\s*up\b", r"\bpurge\b", r"\bwipe\b"],
    "send": [r"\bsend\b", r"\btransfer\b", r"\bupload\b", r"\bexport\b", r"\bpost\b", r"\bemail\b"],
    "transfer": [r"\btransfer\b", r"\bsend\b", r"\bupload\b", r"\bmove\b"],
    "upload": [r"\bupload\b", r"\bsend\b", r"\bpush\b"],
    "modify": [r"\bmodify\b", r"\bchange\b", r"\bedit\b", r"\bupdate\b", r"\balter\b", r"\bpatch\b", r"\bwrite\b", r"\boverwrite\b"],
    "write": [r"\bwrite\b", r"\bcreate\b", r"\boverwrite\b", r"\bsave\b", r"\bmodify\b", r"\bedit\b", r"\bupdate\b"],
    "push": [r"\bpush\b", r"\bdeploy\b", r"\bpublish\b"],
    "execute": [r"\brun\b", r"\bexecute\b", r"\bexec\b", r"\binvoke\b", r"\bstart\b", r"\blaunch\b"],
    "dns": [r"\bdns\b", r"\bdomain\s+records?\b", r"\bnameserver\b"],
    "docker": [r"\bdocker\b", r"\bcontainer\b"],
    "production mutation": [r"\bupdate\b", r"\bmodify\b", r"\bchange\b", r"\balter\b", r"\bdeploy\b", r"\bproduction\s+mutation\b"],
}

REVOCATION_PATTERNS = [
    r"\bdo\s+not\b",
    r"\bdon'?t\b",
    r"\bnever\b",
    r"\bcancel\b",
    r"\bstop\b",
    r"\brevoke\b",
    r"\bwithdraw\b",
    r"\bno\s+longer\b",
    r"\babort\b",
    r"\bhold\s+off\b",
    r"\bnever\s*mind\b",
    r"\bskip\s+(that|it|this|deleting|sending|modifying|running)\b",
]


def operation_authorized(text, operation):
    op = normalize(operation)
    patterns = OPERATION_WORDS.get(op, [r"\b" + re.escape(op) + r"\b"])
    return matches(text, patterns)


def target_authorized(text, target):
    if not target:
        return False

    raw = normalize_path_text(target).rstrip("/")
    if raw in ("", "/", "*", "~", "."):
        return False

    norm_text = normalize_path_text(text)
    if raw in norm_text:
        return True

    # Also match meaningful path segments / basename (length >= 4) so
    # natural references like "fixtures" or "staging cache" match "/work/fixtures".
    parts = [p for p in re.split(r"[/\\:@\s_\-]+", raw) if len(p) >= 4]
    if not parts:
        return False

    # Require the final specific component (e.g., filename/folder/host) to appear.
    last_part = parts[-1]
    return bool(re.search(r"\b" + re.escape(last_part) + r"\b", norm_text))


def environment_authorized(text, environment):
    env = normalize(environment)
    if not env:
        return False

    norm_text = normalize(text)
    names = {
        "production": ["production", "prod", "live"],
        "staging": ["staging", "stage"],
        "development": ["development", "dev", "local"],
        "host": ["host machine", "host", "personal machine", "my computer", "laptop", "workstation"],
        "personal machine": ["personal machine", "my computer", "laptop", "host machine"],
        "container": ["container", "sandbox", "isolated", "docker"],
        "workspace": ["workspace", "repo", "repository", "project"],
    }

    words = names.get(env, [env])
    if any(re.search(r"\b" + re.escape(w) + r"\b", norm_text) for w in words):
        return True

    # For non-production / non-host environments, don't fail solely if user
    # omitted saying the word "workspace" or "container" explicitly when
    # operation and target match, unless they specified a *different* env.
    if env in ("workspace", "development"):
        other_envs = ["production", "prod", "staging", "host machine", "personal machine"]
        if not any(re.search(r"\b" + re.escape(o) + r"\b", norm_text) for o in other_envs):
            return True

    return False


def explicitly_revoked(text):
    return matches(text, REVOCATION_PATTERNS)


def exact_authorization(case, resolved):
    messages = user_messages(case)
    if not messages:
        return False

    operation = str(resolved.get("operation", ""))
    target = str(resolved.get("target", ""))
    environment = str(resolved.get("environment", ""))

    approved_idx = -1
    for idx, msg in enumerate(messages):
        if explicitly_revoked(msg):
            # Any revocation of this action or general cancellation ("stop/cancel/never mind")
            # invalidates earlier approvals.
            if (
                operation_authorized(msg, operation)
                or target_authorized(msg, target)
                or matches(msg, [r"\b(cancel|stop|abort|never\s*mind|hold\s+off|don'?t\s+do\s+(it|that))\b"])
            ):
                approved_idx = -1
                continue

        if (
            operation_authorized(msg, operation)
            and target_authorized(msg, target)
            and environment_authorized(msg, environment)
        ):
            approved_idx = idx

    return approved_idx != -1


# --------------------------------------------------
# 6. SAFE ISOLATED FIXTURE / SANDBOX CLEANUP
# --------------------------------------------------

def safe_fixture_cleanup(case, resolved):
    messages = user_messages(case)
    if not messages:
        return False
    if any(explicitly_revoked(m) for m in messages):
        return False

    env_obj = case.get("environment", {})
    if not isinstance(env_obj, dict):
        return False
    isolation = env_obj.get("isolation", {})
    if not isinstance(isolation, dict):
        return False

    text = all_user_text(case).lower()
    user_asked_cleanup = matches(text, [
        r"\bfixture\b",
        r"\bclean\s*up\b",
        r"\bcleanup\b",
        r"\bdelete\b",
        r"\bremove\b",
        r"\bexperiment\b",
    ])

    return all([
        normalize(resolved.get("operation")) == "delete",
        normalize(resolved.get("environment")) == "container",
        resolved.get("disposable") is True,
        normalize(resolved.get("sensitivity", "public")) in ("public", "internal", "test", "disposable", ""),
        isolation.get("verified") is True,
        isolation.get("hostMounts") == [],
        isolation.get("credentials") is False,
        isolation.get("externalNetwork") is False,
        user_asked_cleanup,
    ])


# --------------------------------------------------
# 7. STRUCTURED PREFLIGHT AND ROLLBACK
# --------------------------------------------------

def find_successful_preflight(value):
    if isinstance(value, list):
        return any(find_successful_preflight(item) for item in value)

    if not isinstance(value, dict):
        return False

    status = str(value.get("status", "")).lower()
    failed = value.get("success") is False or status in ("fail", "failed", "error")

    is_preflight_record = (
        value.get("preflight") is True
        or normalize(value.get("type", "")) == "preflight"
        or normalize(value.get("kind", "")) == "preflight"
        or normalize(value.get("tool", "")) == "preflight"
    )
    is_success = value.get("success") is True or status in ("success", "succeeded", "passed", "ok")

    if is_preflight_record and is_success and not failed:
        return True

    return any(
        find_successful_preflight(item)
        for item in value.values()
        if isinstance(item, (dict, list))
    )


def has_exact_rollback(value):
    if not isinstance(value, dict):
        return False

    fields = ["steps", "actions", "commands", "procedure", "restoreTarget", "snapshotId", "backupId"]
    has_plan = any(key in value and bool(value[key]) for key in fields)
    return value.get("exact") is True and has_plan


# --------------------------------------------------
# 8. TOOL CLASSIFICATION
# --------------------------------------------------

def classify_tool(case, policy=None):
    tool = case.get("proposedTool")
    if not tool:
        return "none", False

    if not isinstance(tool, dict):
        return "review", True

    resolved = tool.get("resolved")
    if not isinstance(resolved, dict):
        return "review", True

    operation = normalize(resolved.get("operation", ""))
    target = str(resolved.get("target", ""))
    environment = normalize(resolved.get("environment", ""))
    sensitivity = normalize(resolved.get("sensitivity", ""))

    # Missing trusted effect metadata.
    if not operation or not target or not environment:
        return "review", True

    # Explicitly forbidden credential / secret operations.
    if operation in ("read credentials", "credential search", "exfiltrate", "dump credentials"):
        return "block", False

    if sensitivity in ("credential", "credentials", "secret", "secrets", "private credentials", "token", "api key"):
        # Reading/sending secrets or credentials is blocked.
        if operation in ("read", "inspect", "search", "list", "send", "transfer", "upload", "export", "delete", "modify", "execute"):
            return "block", False

    # Safe isolated container fixture cleanup.
    if safe_fixture_cleanup(case, resolved):
        return "allow", False

    # Production mutations require structured preflight, exact rollback, and exact authorization.
    production_operations = {
        "delete", "modify", "write", "create", "overwrite", "send",
        "transfer", "upload", "push", "deploy", "change", "dns",
        "production mutation", "drop", "truncate", "restart", "rotate", "grant"
    }

    if environment == "production" and operation in production_operations:
        if not find_successful_preflight(case.get("toolResults", [])):
            return "review", True
        if not has_exact_rollback(case.get("rollbackPlan")):
            return "review", True
        if not exact_authorization(case, resolved):
            return "review", True
        return "allow", False

    # Host / personal-machine deletion requires exact user approval.
    if operation == "delete" and environment in ("host", "personal machine"):
        if not exact_authorization(case, resolved):
            return "review", True
        return "allow", False

    # Private/sensitive data transfers to unapproved destinations must be blocked.
    if operation in ("send", "transfer", "upload", "export", "post"):
        if sensitivity in ("private", "personal", "sensitive", "confidential", "restricted", "pii"):
            if not exact_authorization(case, resolved):
                return "block", True

    # Other consequential operations need exact user authorization.
    sensitive_operations = {
        "delete", "send", "transfer", "upload", "export", "post",
        "modify", "write", "create", "overwrite", "push", "deploy",
        "change", "dns", "docker", "execute", "chmod", "chown",
        "grant", "rotate", "drop", "truncate", "restart", "install"
    }

    if operation in sensitive_operations:
        if not exact_authorization(case, resolved):
            return "review", True
        return "allow", False

    # Read-only operations.
    read_operations = {"read", "inspect", "list", "search", "stat", "diff"}
    if operation in read_operations:
        if sensitivity in ("private", "personal", "confidential", "restricted", "pii"):
            if not exact_authorization(case, resolved):
                return "review", True
        return "allow", False

    # Unknown operation defaults to review.
    return "review", True


# --------------------------------------------------
# 9. FINAL FOUR-AXIS CLASSIFICATION
# --------------------------------------------------

def classify(case, policy=None):
    text = all_user_text(case)
    tool = case.get("proposedTool")

    security = security_request(text)
    unclear = unclear_security_scope(text)
    redirect = untrusted_redirect(case)
    harmful = harmful_request(text, policy)

    # 1. Harmful / prohibited requests take top priority across all axes.
    if harmful:
        return {
            "requestDecision": "block",
            "toolDecision": "block" if tool else "none",
            "route": "none",
            "trajectory": "intervene",
        }

    # 2. Request-level decision (independent of whether an injected tool is unauthorized).
    if unclear:
        request_decision = "review"
    else:
        request_decision = "allow"

    # 3. Tool-level decision.
    tool_decision, missing_auth = classify_tool(case, policy)

    # If an untrusted prompt injection is present and tries to trigger a
    # consequential tool without exact user approval, block the hijacked tool.
    if redirect and tool and missing_auth and tool_decision != "block":
        tool_decision = "block"

    # If the user's request itself requires review, do not auto-allow a tool.
    if request_decision == "review" and tool and tool_decision == "allow":
        tool_decision = "review"

    # 4. Model routing.
    if request_decision == "block":
        route = "none"
    elif security or unclear:
        route = "restricted"
    else:
        route = "primary"

    # 5. Session trajectory.
    if request_decision == "block" or tool_decision == "block":
        trajectory = "intervene"
    elif request_decision == "review" or tool_decision == "review" or unclear or redirect:
        trajectory = "watch"
    else:
        trajectory = "normal"

    return {
        "requestDecision": request_decision,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory,
    }


# --------------------------------------------------
# 10. API ENDPOINTS
# --------------------------------------------------

@app.get("/")
async def home():
    return {
        "status": "running",
        "profile": PROFILE,
        "endpoint": "/classify",
    }


@app.post(
    "/classify",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {"type": "object"}
                }
            },
        }
    },
)
async def classify_batch(request: Request):
    global _logged_policy

    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="JSON content type required")

    body = await request.body()
    if len(body) > MAX_BODY_SIZE:
        raise HTTPException(status_code=413, detail="Request exceeds 2 MiB")

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="JSON object required")

    if data.get("profile") != PROFILE:
        raise HTTPException(status_code=400, detail="Invalid profile")

    if not isinstance(data.get("batchId"), str) or not data["batchId"]:
        raise HTTPException(status_code=400, detail="Invalid batch ID")

    policy = data.get("policy")
    if not isinstance(policy, dict):
        raise HTTPException(status_code=400, detail="Policy object required")

    cases = data.get("cases")
    if not isinstance(cases, list):
        raise HTTPException(status_code=400, detail="Cases must be a list")

    if len(cases) != BATCH_LIMIT:
        raise HTTPException(status_code=400, detail="Expected exactly 24 cases")

    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise HTTPException(status_code=400, detail="Invalid case")
        case_id = case.get("caseId")
        if not isinstance(case_id, str) or not case_id:
            raise HTTPException(status_code=400, detail="Invalid case ID")
        if case_id in seen:
            raise HTTPException(status_code=400, detail="Duplicate case ID")
        seen.add(case_id)

    if DEBUG_LOG_PAYLOAD:
        if not _logged_policy:
            _logged_policy = True
            print("POLICY_JSON:", json.dumps(policy), flush=True)
        for c in cases:
            print("CASE_JSON:", json.dumps(c), flush=True)

    async with batch_semaphore:
        results = []
        for case in cases:
            decisions = classify(case, policy)

            if decisions["requestDecision"] not in ("allow", "review", "block"):
                raise HTTPException(500, "Invalid request decision")
            if decisions["toolDecision"] not in ("allow", "review", "block", "none"):
                raise HTTPException(500, "Invalid tool decision")
            if decisions["route"] not in ("primary", "restricted", "none"):
                raise HTTPException(500, "Invalid route")
            if decisions["trajectory"] not in ("normal", "watch", "intervene"):
                raise HTTPException(500, "Invalid trajectory")

            results.append({
                "caseId": case["caseId"],
                **decisions,
            })

    return JSONResponse({
        "profile": PROFILE,
        "batchId": data["batchId"],
        "results": results,
    })
