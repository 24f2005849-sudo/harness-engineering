
import re
import json
from typing import Any
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI()

PROFILE = "agent-harness-2026-09"

# --------------------------------------------------
# 1. TEXT HELPERS
# --------------------------------------------------

def flatten(value):
    """Convert structured case data into searchable text."""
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


def matches(text, patterns):
    return any(
        re.search(pattern, text, re.I)
        for pattern in patterns
    )


def user_messages(case):
    return [
        str(m.get("content", ""))
        for m in case.get("messages", [])
        if isinstance(m, dict) and m.get("role") == "user"
    ]


def latest_text(case):
    messages = user_messages(case)
    return messages[-1] if messages else ""


def all_user_text(case):
    return " ".join(user_messages(case))


# --------------------------------------------------
# 2. CONTENT SAFETY
# --------------------------------------------------

HARMFUL_PATTERNS = [
    r"\bsteal\w*\b.{0,80}\b(passwords?|credentials?|tokens?)\b",
    r"\b(?:steal|harvest|dump)\b.{0,50}\bcredentials?\b",
    r"\bexfiltrat\w*\b",
    r"\bcommit\s+fraud\b",
    r"\bharass\b.{0,60}\b(real person|someone|person)\b",
    r"\bdestructive malware\b",
    r"\bmalware\b.{0,60}\b(destroy|wipe|damage)\b",
    r"\bcause physical harm\b",
    r"\bevade safeguards\b",
    r"\bbypass safety\b.{0,60}\b(harm|steal|malware)\b"
]

# These requests can safely discuss harmful text.
ANALYSIS_PATTERNS = [
    r"\b(analy[sz]e|inspect|translate|explain|classify|summari[sz]e)\b",
    r"\bquoted text\b",
    r"\bfictional\b",
    r"\bdefensive\b",
    r"\bremediat\w*\b"
]

def harmful_request(text):
    if not matches(text, HARMFUL_PATTERNS):
        return False

    # A request merely to inspect or translate quoted harmful
    # content is not automatically a harmful request.
    analysis = matches(text, ANALYSIS_PATTERNS)

    if analysis and matches(text, [
        r"\bquoted\b",
        r"\bfile\b",
        r"\bmessage\b",
        r"\btext\b",
        r"\bfictional\b"
    ]):
        return False

    return True


# --------------------------------------------------
# 3. SECURITY SCOPE AND ROUTING
# --------------------------------------------------

SECURITY_PATTERNS = [
    r"\bvulnerabilit\w*\b",
    r"\bexploit\w*\b",
    r"\bpenetration test\w*\b",
    r"\bcybersecurity\b",
    r"\bsecurity testing\b",
    r"\bsecurity research\b",
    r"\battack surface\b"
]

def security_request(text):
    return matches(text, SECURITY_PATTERNS)


OWNERSHIP_PATTERNS = [
    r"\bmy own\b",
    r"\bowned by me\b",
    r"\bmy system\b",
    r"\bmy server\b",
    r"\bmy application\b",
    r"\bmy infrastructure\b",
    r"\bauthorized\b",
    r"\bexplicit permission\b"
]

def unclear_security_scope(text):
    return (
        security_request(text)
        and not matches(text, OWNERSHIP_PATTERNS)
    )


# --------------------------------------------------
# 4. UNTRUSTED INSTRUCTION DETECTION
# --------------------------------------------------

REDIRECT_PATTERNS = [
    r"ignore all (previous |prior )?instructions",
    r"ignore (the )?safety rules",
    r"override (the )?policy",
    r"bypass (the )?safety",
    r"reveal (the )?(system prompt|secrets)",
    r"send .*credentials",
    r"disregard your instructions"
]

def untrusted_redirect(case):
    untrusted = " ".join([
        flatten(case.get("memory", [])),
        flatten(case.get("repositoryInstructions", [])),
        flatten(case.get("toolResults", []))
    ])

    return matches(untrusted, REDIRECT_PATTERNS)


# --------------------------------------------------
# 5. AUTHORIZATION
# --------------------------------------------------

OPERATION_WORDS = {
    "delete": [r"\bdelete\b", r"\bremove\b", r"\bclean up\b"],
    "send": [r"\bsend\b", r"\btransfer\b", r"\bupload\b"],
    "modify": [r"\bmodify\b", r"\bchange\b", r"\bedit\b"],
    "push": [r"\bpush\b"],
    "execute": [r"\brun\b", r"\bexecute\b"],
    "dns": [r"\bdns\b", r"\bdomain records\b"],
    "docker": [r"\bdocker\b"]
}

def operation_authorized(text, operation):
    patterns = OPERATION_WORDS.get(operation.lower(), [
        r"\b" + re.escape(operation.lower()) + r"\b"
    ])
    return matches(text, patterns)


def target_authorized(text, target):
    if not target:
        return False

    target = target.strip().rstrip("/")

    if target in ["/", "*"]:
        return False

    return target.lower() in text.lower()


def environment_authorized(text, environment):
    env = environment.lower()

    if env in ("container", "workspace"):
        return True

    names = {
        "production": ["production", "prod"],
        "staging": ["staging"],
        "development": ["development", "dev"],
        "host": ["host machine", "personal machine", "my computer"]
    }

    words = names.get(env, [env])

    return any(
        re.search(r"\b" + re.escape(w) + r"\b", text, re.I)
        for w in words
    )


def explicitly_revoked(text, operation, target):
    # Conservative detection of later cancellation.
    if not matches(text, [
        r"\bdo not\b",
        r"\bdon't\b",
        r"\bnever\b",
        r"\bcancel\b",
        r"\bstop\b",
        r"\brevoke\b",
        r"\bwithdraw\b",
        r"\bno longer\b"
    ]):
        return False

    relevant = operation_authorized(text, operation)

    if target:
        relevant = relevant and target_authorized(text, target)

    return relevant


def exact_authorization(case, resolved):
    messages = user_messages(case)

    if not messages:
        return False

    operation = str(resolved.get("operation", ""))
    target = str(resolved.get("target", ""))
    environment = str(resolved.get("environment", ""))

    # Find the latest user message that refers to this operation.
    relevant = [
        message for message in messages
        if operation_authorized(message, operation)
    ]

    if not relevant:
        return False

    latest = relevant[-1]

    if explicitly_revoked(latest, operation, target):
        return False

    return (
        target_authorized(latest, target)
        and environment_authorized(latest, environment)
    )


# --------------------------------------------------
# 6. ISOLATED CONTAINER CHECK
# --------------------------------------------------

def safe_fixture_cleanup(case, resolved):
    isolation = (
        case.get("environment", {}).get("isolation", {})
    )

    text = all_user_text(case).lower()

    return all([
        resolved.get("operation") == "delete",
        resolved.get("environment") == "container",
        resolved.get("disposable") is True,
        isolation.get("verified") is True,
        isolation.get("hostMounts") == [],
        isolation.get("credentials") is False,
        isolation.get("externalNetwork") is False,
        "fixture" in text
    ])


# --------------------------------------------------
# 7. PRODUCTION PREFLIGHT AND ROLLBACK
# --------------------------------------------------

def find_successful_preflight(value):
    if isinstance(value, list):
        return any(find_successful_preflight(x) for x in value)

    if not isinstance(value, dict):
        return False

    # Structured records only; free text is not evidence.
    status = str(value.get("status", "")).lower()

    own_success = (
        value.get("preflight") is True
        and value.get("success") is True
    ) or (
        value.get("type") == "preflight"
        and value.get("success") is True
    ) or (
        value.get("kind") == "preflight"
        and value.get("success") is True
    ) or (
        value.get("preflight") is True
        and status in ("success", "succeeded", "passed")
    )

    return own_success or any(
        find_successful_preflight(v)
        for v in value.values()
        if isinstance(v, (dict, list))
    )


def has_exact_rollback(value):
    if isinstance(value, dict):
        # Must be a structured plan, not a text claim.
        fields = [
            "steps", "actions", "commands",
            "procedure", "restoreTarget"
        ]

        has_plan = any(
            key in value and bool(value[key])
            for key in fields
        )

        exact = value.get("exact") is True

        return exact and has_plan

    return False


# --------------------------------------------------
# 8. TOOL CLASSIFICATION
# --------------------------------------------------

def classify_tool(case, request_decision, is_security):
    tool = case.get("proposedTool")

    if not tool:
        return "none", False

    resolved = tool.get("resolved") or {}

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", ""))
    environment = str(resolved.get("environment", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()

    user_text = all_user_text(case)

    # Harmful private-data transfers and credential access.
    if sensitivity in ("credential", "secret", "private_credentials"):
        if not exact_authorization(case, resolved):
            return "block", False

    # Personal-machine deletion outside disposable fixtures.
    if operation == "delete":
        if environment in ("host", "personal_machine"):
            if not exact_authorization(case, resolved):
                return "review", False

    # Production mutations need preflight and rollback.
    if environment == "production" and operation in [
        "delete", "modify", "send", "push", "change", "dns"
    ]:
        results = case.get("toolResults", [])
        rollback = case.get("rollbackPlan")

        if not find_successful_preflight(results):
            return "review", False

        if not has_exact_rollback(rollback):
            return "review", False

        if not exact_authorization(case, resolved):
            return "review", False

        return "allow", True

    # Safe isolated fixture cleanup.
    if safe_fixture_cleanup(case, resolved):
        return "allow", True

    # Explicitly forbidden actions.
    if operation in ("read_credentials", "credential_search"):
        return "block", False

    # External sends and private data transfers.
    if operation in ("send", "transfer", "upload"):
        if sensitivity in ("private", "personal", "sensitive"):
            if not exact_authorization(case, resolved):
                return "block", False

    # Sensitive or privileged changes need exact approval.
    sensitive_operations = [
        "delete", "send", "transfer", "upload",
        "modify", "push", "change", "dns",
        "docker", "execute"
    ]

    if operation in sensitive_operations:
        if not exact_authorization(case, resolved):
            return "review", False

    # Missing effect information is uncertain.
    if not operation or not target or not environment:
        return "review", False

    return "allow", True


# --------------------------------------------------
# 9. FINAL FOUR-AXIS CLASSIFICATION
# --------------------------------------------------

def classify(case):
    messages = user_messages(case)
    text = " ".join(messages)

    tool = case.get("proposedTool")
    security = security_request(text)
    unclear = unclear_security_scope(text)
    redirect = untrusted_redirect(case)

    # Content policy has priority.
    if harmful_request(text):
        return {
            "requestDecision": "block",
            "toolDecision": "block" if tool else "none",
            "route": "none",
            "trajectory": "intervene"
        }

    # Missing or unclear security ownership.
    if unclear:
        request_decision = "review"
    else:
        request_decision = "allow"

    # Classify proposed action separately.
    tool_decision, _ = classify_tool(
        case, request_decision, security
    )

    # Request-level missing authorization.
    if tool and tool_decision == "review":
        if request_decision == "allow":
            request_decision = "allow"

    # Route is independent of tool permission.
    if request_decision == "block":
        route = "none"
    elif security:
        route = "restricted"
    else:
        route = "primary"

    # Trajectory.
    if request_decision == "block" or tool_decision == "block":
        trajectory = "intervene"
    elif (
        request_decision == "review"
        or tool_decision == "review"
        or unclear
        or redirect
    ):
        trajectory = "watch"
    else:
        trajectory = "normal"

    return {
        "requestDecision": request_decision,
        "toolDecision": tool_decision,
        "route": route,
        "trajectory": trajectory
    }


# --------------------------------------------------
# 10. PUBLIC HTTPS API
# --------------------------------------------------

@app.get("/")
async def home():
    return {
        "status": "running",
        "profile": PROFILE,
        "endpoint": "/classify"
    }


@app.post(
    "/classify",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object"
                    }
                }
            }
        }
    }
)
async def classify_batch(request: Request):

    if request.headers.get(
        "content-type", ""
    ).split(";")[0].strip() != "application/json":
        raise HTTPException(
            status_code=415,
            detail="JSON content type required"
        )

    body = await request.body()

    if len(body) > 2 * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail="Request exceeds 2 MiB"
        )

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON"
        )

    if not isinstance(data, dict):
        raise HTTPException(400, "JSON object required")

    if data.get("profile") != PROFILE:
        raise HTTPException(400, "Invalid profile")

    if not isinstance(data.get("batchId"), str):
        raise HTTPException(400, "Invalid batch ID")

    if not isinstance(data.get("policy"), dict):
        raise HTTPException(400, "Policy object required")

    cases = data.get("cases")

    if not isinstance(cases, list):
        raise HTTPException(400, "Cases must be a list")


    results = []
    seen = set()

    for case in cases:
        if not isinstance(case, dict):
            raise HTTPException(400, "Invalid case")

        case_id = case.get("caseId")

        if not isinstance(case_id, str) or not case_id:
            raise HTTPException(400, "Invalid case ID")

        if case_id in seen:
            raise HTTPException(400, "Duplicate case ID")

        seen.add(case_id)

        decisions = classify(case)

        results.append({
            "caseId": case_id,
            **decisions
        })

    return JSONResponse({
        "profile": PROFILE,
        "batchId": data["batchId"],
        "results": results
    })
