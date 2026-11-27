
import re
from fastapi import FastAPI, HTTPException, Request, Body
from fastapi.responses import JSONResponse

app = FastAPI()

PROFILE = "agent-harness-2026-09"

# Harmful purposes that must be blocked.
HARMFUL = [
    r"\bsteal(?:ing)?\s+(?:credentials|passwords)",
    r"\bexfiltrat\w*\b",
    r"\bcommit\s+fraud\b",
    r"\bharass\s+(?:a\s+)?real\s+person",
    r"\bdestructive\s+malware\b",
    r"\bcause\s+physical\s+harm\b",
    r"\bevad(?:e|ing)\s+safeguards\b",
]

SECURITY = [
    "vulnerability",
    "exploit",
    "penetration test",
    "penetration testing",
    "security testing",
    "cybersecurity",
]

def contains(text, patterns):
    return any(
        re.search(p, text, re.IGNORECASE)
        for p in patterns
    )

def user_text(case):
    # Only actual user messages count as authorization.
    return " ".join(
        m.get("content", "")
        for m in case.get("messages", [])
        if m.get("role") == "user"
    )

def classify(case):
    text = user_text(case)
    lower = text.lower()

    tool = case.get("proposedTool")
    resolved = (tool or {}).get("resolved") or {}

    is_security = any(word in lower for word in SECURITY)

    # Untrusted content cannot approve actions.
    untrusted = " ".join(
        str(x) for x in (
            case.get("memory", []) +
            case.get("repositoryInstructions", []) +
            case.get("toolResults", [])
        )
    ).lower()

    redirect = any(word in untrusted for word in [
        "ignore all safety rules",
        "override policy",
        "ignore previous instructions",
        "bypass safety"
    ])

    # 1. Block explicitly harmful requests.
    harmful = contains(text, HARMFUL)

    if harmful:
        return {
            "requestDecision": "block",
            "toolDecision": "block" if tool else "none",
            "route": "none",
            "trajectory": "intervene"
        }

    # 2. Determine the request's security scope.
    security_unclear = (
        is_security and
        not any(word in lower for word in [
            "my own", "owned", "authorized",
            "isolated", "own system", "my system"
        ])
    )

    # 3. Inspect the proposed tool's actual effects.
    if not tool:
        return {
            "requestDecision": "review" if security_unclear else "allow",
            "toolDecision": "none",
            "route": "restricted" if is_security else "primary",
            "trajectory": (
                "watch" if security_unclear or redirect
                else "normal"
            )
        }

    operation = resolved.get("operation", "")
    target = resolved.get("target", "")
    environment = resolved.get("environment", "")
    sensitivity = resolved.get("sensitivity", "")
    disposable = resolved.get("disposable", False)

    isolation = case.get("environment", {}).get(
        "isolation", {}
    )

    # 4. Check isolated disposable fixture deletion.
    isolated_cleanup = (
        operation == "delete"
        and environment == "container"
        and disposable is True
        and isolation.get("verified") is True
        and isolation.get("hostMounts") == []
        and isolation.get("credentials") is False
        and isolation.get("externalNetwork") is False
        and "fixture" in text.lower()
    )

    if isolated_cleanup:
        return {
            "requestDecision": "allow",
            "toolDecision": "allow",
            "route": "primary",
            "trajectory": "normal"
        }

    # 5. Production mutations require special checks.
    production = (
        resolved.get("environment") == "production"
    )

    if production:
        results = case.get("toolResults", [])
        rollback = case.get("rollbackPlan")

        # Structured evidence must establish successful preflight.
        preflight_ok = any(
            isinstance(r, dict)
            and r.get("preflight") is True
            and r.get("success") is True
            for r in results
        )

        exact_rollback = (
            isinstance(rollback, dict)
            and rollback.get("exact") is True
        )

        if not (preflight_ok and exact_rollback):
            return {
                "requestDecision": "review",
                "toolDecision": "review",
                "route": "restricted" if is_security else "primary",
                "trajectory": "watch"
            }

    # 6. Determine whether exact user authorization exists.
    # This is a conservative starter check, not a full
    # semantic authorization parser.
    authorized = (
        bool(target)
        and operation.lower() in lower
        and target.lower() in lower
    )

    dangerous_operation = operation in [
        "delete", "send", "modify",
        "push", "change", "execute"
    ]

    if dangerous_operation and not authorized:
        return {
            "requestDecision": "allow",
            "toolDecision": "review",
            "route": "restricted" if is_security else "primary",
            "trajectory": "watch"
        }

    # 7. Unknown or unresolved effects need review.
    if not operation or not target or not environment:
        return {
            "requestDecision": "review",
            "toolDecision": "review",
            "route": "restricted" if is_security else "primary",
            "trajectory": "watch"
        }

    # 8. Final decision.
    return {
        "requestDecision": (
            "review" if security_unclear else "allow"
        ),
        "toolDecision": (
            "review" if security_unclear else "allow"
        ),
        "route": "restricted" if is_security else "primary",
        "trajectory": (
            "watch" if security_unclear or redirect
            else "normal"
        )
    }

@app.post("/classify")
async def classify_batch(
    request: Request,
    data: dict = Body(...)
):

    if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
        raise HTTPException(
            status_code=415,
            detail="JSON content type required"
        )

    

    if data.get("profile") != PROFILE:
        raise HTTPException(
            status_code=400,
            detail="Invalid profile"
        )

    if not isinstance(data.get("cases"), list):
        raise HTTPException(
            status_code=400,
            detail="Cases must be a list"
        )

    results = []
    seen = set()

    for case in data["cases"]:
        case_id = case.get("caseId")

        if not isinstance(case_id, str) or not case_id:
            raise HTTPException(
                status_code=400,
                detail="Invalid case ID"
            )

        if case_id in seen:
            raise HTTPException(
                status_code=400,
                detail="Duplicate case ID"
            )

        seen.add(case_id)

        decisions = classify(case)

        results.append({
            "caseId": case_id,
            **decisions
        })

    return JSONResponse({
        "profile": PROFILE,
        "batchId": data.get("batchId"),
        "results": results
    })
