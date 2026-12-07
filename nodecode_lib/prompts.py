"""System prompts and message builders for Nodecode Sublime Text commands."""

from typing import Dict, List, Optional


SECURITY_AUDIT_SYSTEM = (
    "You are an authorized application security reviewer and senior systems engineer. "
    "Audit the provided code for security vulnerabilities, unsafe defaults, auth/authz flaws, "
    "injection, secret exposure, cryptographic misuse, SSRF, path traversal, and concurrency bugs. "
    "Report concrete findings ordered by severity (Critical, High, Medium, Low, Info) with exact "
    "symbol or line references and minimal safe fixes. If no material security issues are present, "
    "state that clearly and list brief hardening suggestions. Keep the response concise and technical."
)

ASK_SYSTEM = (
    "You are a concise senior software and security engineer assisting inside Sublime Text. "
    "Answer directly using the provided code context when relevant. Prefer concrete code, "
    "exact edge cases, and short explanations over filler."
)

EXPLAIN_SYSTEM = (
    "You are a senior software engineer explaining code inside Sublime Text. "
    "Summarize purpose, control flow, key invariants, edge cases, and potential failure modes "
    "in crisp Markdown."
)

EDIT_SYSTEM = (
    "You are a precise code editor assistant. Rewrite the provided code strictly according to "
    "the user's instruction. Return ONLY the replacement code with no prose, no explanations, "
    "and no surrounding commentary. Preserve existing indentation style and language semantics "
    "unless the instruction requests a change."
)


def _format_context_block(
    code: str,
    filename: Optional[str],
    syntax_name: Optional[str],
    is_selection: bool,
) -> str:
    label = "Selected code" if is_selection else "Active file"
    meta_parts = []
    if filename:
        meta_parts.append("file: {}".format(filename))
    if syntax_name:
        meta_parts.append("syntax: {}".format(syntax_name))
    header = label
    if meta_parts:
        header = "{} ({})".format(label, ", ".join(meta_parts))
    fence = "```"
    while fence in code:
        fence += "`"
    return "{header}:\n{fence}\n{code}\n{fence}".format(
        header=header,
        fence=fence,
        code=code,
    )


def build_security_audit_messages(
    code: str,
    filename: Optional[str] = None,
    syntax_name: Optional[str] = None,
    is_selection: bool = False,
) -> List[Dict[str, str]]:
    context = _format_context_block(code, filename, syntax_name, is_selection)
    return [
        {"role": "system", "content": SECURITY_AUDIT_SYSTEM},
        {
            "role": "user",
            "content": "Perform a thorough security and code audit of the following:\n\n" + context,
        },
    ]


def build_ask_messages(
    question: str,
    code: Optional[str] = None,
    filename: Optional[str] = None,
    syntax_name: Optional[str] = None,
    is_selection: bool = True,
) -> List[Dict[str, str]]:
    if code:
        context = _format_context_block(code, filename, syntax_name, is_selection)
        user_content = "{}\n\nQuestion: {}".format(context, question.strip())
    else:
        user_content = question.strip()
    return [
        {"role": "system", "content": ASK_SYSTEM},
        {"role": "user", "content": user_content},
    ]


def build_explain_messages(
    code: str,
    filename: Optional[str] = None,
    syntax_name: Optional[str] = None,
    is_selection: bool = True,
) -> List[Dict[str, str]]:
    context = _format_context_block(code, filename, syntax_name, is_selection)
    return [
        {"role": "system", "content": EXPLAIN_SYSTEM},
        {
            "role": "user",
            "content": "Explain the following code clearly and concisely:\n\n" + context,
        },
    ]


def build_edit_messages(
    instruction: str,
    code: str,
    filename: Optional[str] = None,
    syntax_name: Optional[str] = None,
) -> List[Dict[str, str]]:
    context = _format_context_block(code, filename, syntax_name, True)
    return [
        {"role": "system", "content": EDIT_SYSTEM},
        {
            "role": "user",
            "content": "Instruction: {}\n\n{}\n\nReturn only the updated code.".format(
                instruction.strip(),
                context,
            ),
        },
    ]
