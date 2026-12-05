"""受控报告包的保密护栏。

保密附件中的唯一短语 ``XY-SECRET`` 只能存在于内部视图与内部审计证据中；
所有对外投影（外发包、交付文件、失败回执、错误消息）在离开服务前都必须
经过 :func:`assert_external_clean` 校验。护栏只做递归扫描，绝不把命中的
保密短语写进任何对外对象（连“扫描命中的短语名”都不行，避免自泄露）。
"""
from __future__ import annotations

import json
from typing import Any, Iterable

#: 保密附件中约定的唯一可追踪短语（canary）。
SECRET_MARKER = "XY-SECRET"

#: 对外错误/回执里统一使用的脱敏占位。
REDACTION_PLACEHOLDER = "[保密内容已屏蔽]"


class ControlledError(Exception):
    """受控包业务拒绝；``code`` 为稳定错误码，``message`` 保证不含保密原文。"""

    def __init__(
        self,
        code: str,
        message: str,
        receipt: dict[str, Any] | None = None,
        *,
        http_status: int = 200,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.receipt: dict[str, Any] = receipt or {}
        self.http_status = http_status

    def envelope(self) -> dict[str, Any]:
        return {
            "ok": False,
            "code": self.code,
            "message": self.message,
            "receipt": self.receipt,
        }


class SecretLeakError(ControlledError):
    """对外对象中检出保密短语；抛出时只带静态安全消息。"""

    def __init__(self, hits: list[dict[str, str]] | None = None) -> None:
        super().__init__(
            "SECRET_GUARD_BLOCKED",
            "外发内容未通过保密校验，交付已中止并记录失败回执",
            {"hits": [{"path": h.get("path", "")} for h in (hits or [])]},
        )


def normalize_phrases(phrases: Any) -> list[str]:
    """把字符串/列表形式的保密短语配置归一化为非空字符串列表。"""
    if not phrases:
        return [SECRET_MARKER]
    if isinstance(phrases, str):
        phrases = [phrases]
    result: list[str] = []
    for item in phrases:
        text = str(item).strip()
        if text and text not in result:
            result.append(text)
    return result or [SECRET_MARKER]


def find_phrases(text: Any, phrases: Iterable[str] = (SECRET_MARKER,)) -> list[str]:
    """返回文本中实际出现的保密短语（去重、保序）。"""
    if not isinstance(text, str):
        return []
    found: list[str] = []
    for phrase in phrases:
        if phrase and phrase in text and phrase not in found:
            found.append(phrase)
    return found


def scan_value(value: Any, phrases: Iterable[str] = (SECRET_MARKER,), path: str = "$") -> list[dict[str, str]]:
    """递归扫描任意 JSON 友好对象，返回命中位置（只记录路径，不记录命中内容）。"""
    hits: list[dict[str, str]] = []
    if isinstance(value, str):
        for phrase in phrases:
            if phrase and phrase in value:
                hits.append({"path": path, "phrase": phrase})
    elif isinstance(value, dict):
        for key, sub in value.items():
            # 键名本身也可能携带保密短语。
            if isinstance(key, str):
                for phrase in phrases:
                    if phrase and phrase in key:
                        hits.append({"path": f"{path}.{key}", "phrase": phrase})
            hits.extend(scan_value(sub, phrases, f"{path}.{key}"))
    elif isinstance(value, (list, tuple)):
        for index, sub in enumerate(value):
            hits.extend(scan_value(sub, phrases, f"{path}[{index}]"))
    return hits


def assert_external_clean(value: Any, phrases: Iterable[str] = (SECRET_MARKER,)) -> None:
    """对外对象出厂前的强制校验；命中即抛 :class:`SecretLeakError`。"""
    hits = scan_value(value, phrases)
    if hits:
        raise SecretLeakError(hits)


def redact_text(text: str, phrases: Iterable[str] = (SECRET_MARKER,)) -> str:
    """把文本中的保密短语替换为脱敏占位（纵深防御，正常流程不会用到）。"""
    result = text
    for phrase in phrases:
        if phrase:
            result = result.replace(phrase, REDACTION_PLACEHOLDER)
    return result


def safe_json_dumps(value: Any) -> str:
    """序列化对外对象；若混入保密短语则直接抛错，绝不产出带密文的字符串。"""
    encoded = json.dumps(value, ensure_ascii=False, default=str)
    if SECRET_MARKER in encoded:
        raise SecretLeakError([{"path": "$"}])
    return encoded
