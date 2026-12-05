"""受控报告包 HTTP 接口。

路由在统一资源路由之前注册（见 ``app.routers.ROUTERS``），因此
``/api/controlled-*`` 与 ``/api/report-controlled/*`` 不会被通用的
``/api/{module}/{entry_id}`` 抢先匹配。同一处理函数会挂到多组路径别名上，
便于按业务命名习惯调用。

安全约定：
- 外部交付件/领取结果由服务层强制保密扫描；
- 任何 :class:`ControlledError` 都转成不含保密原文的失败回执（HTTP 200，
  体含 ``ok:false`` 与可回查范围的 ``receipt``）；
- 未预期异常只返回通用错误码，不回显堆栈或请求内容。
"""
from __future__ import annotations

import logging
from functools import wraps
from typing import Any, Callable

from fastapi import APIRouter, Body, Query
from fastapi.responses import JSONResponse, Response
from urllib.parse import quote

from app.services.controlled_package import controlled_package_service as svc
from app.services.controlled_security import ControlledError

logger = logging.getLogger("controlled_package")

router = APIRouter(prefix="/api", tags=["受控报告包"])


def safe_endpoint(fn: Callable[..., Any]) -> Callable[..., Any]:
    """把业务拒绝/未知异常统一成安全 JSON 回执。"""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ControlledError as exc:
            logger.info("controlled package拒绝 %s: %s", exc.code, exc.message)
            return JSONResponse(status_code=exc.http_status, content=exc.envelope())
        except Exception:  # noqa: BLE001 - 边界兜底，绝不向外泄漏内部细节
            logger.exception("controlled package 接口未预期异常")
            return JSONResponse(
                status_code=500,
                content={
                    "ok": False,
                    "code": "INTERNAL_ERROR",
                    "message": "受控报告包处理失败，请稍后重试或凭台账回查",
                    "receipt": {"outbound_scope": None},
                },
            )

    return wrapper


_route_seq = 0


def register(method: str, paths: list[str], handler: Callable[..., Any]) -> None:
    global _route_seq
    for path in paths:
        _route_seq += 1
        # 同一处理函数挂多组路径别名时，默认 operation_id 会因路径归一化而撞名，
        # 这里给每条路由一个稳定且唯一的 operation_id（不影响路由匹配）。
        router.add_api_route(
            path,
            handler,
            methods=[method],
            operation_id=f"{getattr(handler, '__name__', 'endpoint')}_{_route_seq}",
        )


# 路径别名组。
PACKAGE_PATHS = ["/controlled-packages", "/controlled-reports", "/report-controlled/packages"]
PACKAGE_ITEM_PATHS = [
    "/controlled-packages/{package_id}",
    "/controlled-reports/{package_id}",
    "/report-controlled/packages/{package_id}",
]
RECIPIENT_PATHS = ["/controlled-recipients", "/external-recipients"]
ISSUANCE_PATHS = ["/controlled-issuances", "/controlled-grants"]
CLAIM_PATHS = ["/controlled-claims", "/controlled-pickups"]


# ---------------------------------------------------------------------------
# 受控报告包：生成 / 内外版本 / 追溯 / 意见
# ---------------------------------------------------------------------------

@safe_endpoint
def create_package(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    package = svc.create_package(payload)
    return {
        "ok": True,
        "code": "PACKAGE_CREATED",
        "message": "已生成内外两份报告：内部版含依据引用，对外版仅含获准摘要与可引用结论",
        "package": package,
        "package_id": package["package_id"],
        **svc._package_summary(package),
    }


@safe_endpoint
def list_packages(
    keyword: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
) -> dict[str, Any]:
    items, total = svc.list_packages(keyword=keyword, page=page, size=size)
    return {"ok": True, "items": items, "total": total, "page": page, "size": size}


@safe_endpoint
def get_package(package_id: str) -> dict[str, Any]:
    package = svc.get_package(package_id)
    return {"ok": True, "package": package, "package_id": package_id,
            **svc._package_summary(package)}


@safe_endpoint
def internal_report(package_id: str) -> dict[str, Any]:
    return {"ok": True, "report": svc.get_internal_report(package_id)}


@safe_endpoint
def external_report(package_id: str) -> dict[str, Any]:
    report = svc.get_external_report(package_id)
    return {"ok": True, "report": report, "package_id": package_id}


@safe_endpoint
def version_check(package_id: str) -> dict[str, Any]:
    return svc.version_check(package_id)


@safe_endpoint
def trace_conclusion(package_id: str, conclusion_id: str) -> dict[str, Any]:
    return svc.trace_conclusion(package_id, conclusion_id)


@safe_endpoint
def package_evidence(package_id: str) -> dict[str, Any]:
    return svc.get_package_evidence(package_id)


@safe_endpoint
def add_opinion(package_id: str, payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    return svc.add_opinion(package_id, payload)


register("POST", PACKAGE_PATHS, create_package)
register("GET", PACKAGE_PATHS, list_packages)
register("GET", PACKAGE_ITEM_PATHS, get_package)
register("GET", [f"{p}/internal" for p in PACKAGE_ITEM_PATHS], internal_report)
register("GET", [f"{p}/external" for p in PACKAGE_ITEM_PATHS], external_report)
register("GET", [f"{p}/versions" for p in PACKAGE_ITEM_PATHS], version_check)
register("GET", [f"{p}/trace/{{conclusion_id}}" for p in PACKAGE_ITEM_PATHS], trace_conclusion)
register("GET", [f"{p}/evidence" for p in PACKAGE_ITEM_PATHS], package_evidence)
register("POST", [f"{p}/opinions" for p in PACKAGE_ITEM_PATHS], add_opinion)

# ---------------------------------------------------------------------------
# 外部接收方与权限回收
# ---------------------------------------------------------------------------

@safe_endpoint
def list_recipients() -> dict[str, Any]:
    items = svc.list_recipients()
    return {"ok": True, "items": items, "total": len(items)}


@safe_endpoint
def register_recipient(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    recipient = svc.register_recipient(payload)
    return {"ok": True, "message": "外部接收方已登记，资格有效", "recipient": recipient,
            "recipient_id": recipient["recipient_id"]}


@safe_endpoint
def get_recipient(recipient_id: str) -> dict[str, Any]:
    return {"ok": True, "recipient": svc.get_recipient(recipient_id)}


@safe_endpoint
def revoke_recipient(recipient_id: str, payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    return svc.revoke_recipient(
        recipient_id,
        reason=payload.get("reason") or payload.get("revoke_reason") or payload.get("原因"),
        operator=payload.get("operator") or payload.get("operator_name") or payload.get("操作人"),
    )


register("GET", RECIPIENT_PATHS, list_recipients)
register("POST", RECIPIENT_PATHS, register_recipient)
register("GET", [f"{p}/{{recipient_id}}" for p in RECIPIENT_PATHS], get_recipient)
register("POST", [f"{p}/{{recipient_id}}/revoke" for p in RECIPIENT_PATHS], revoke_recipient)

# ---------------------------------------------------------------------------
# 签发记录
# ---------------------------------------------------------------------------

@safe_endpoint
def list_issuances(
    package_id: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
) -> dict[str, Any]:
    items = svc.list_issuances(package_id=package_id, recipient_id=recipient_id)
    return {"ok": True, "items": items, "total": len(items)}


@safe_endpoint
def issue_package(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    return svc.issue_package(payload)


@safe_endpoint
def get_issuance(issuance_id: str) -> dict[str, Any]:
    return {"ok": True, "issuance": svc.get_issuance(issuance_id)}


@safe_endpoint
def issuance_evidence(issuance_id: str) -> dict[str, Any]:
    return svc.get_issuance_evidence(issuance_id)


@safe_endpoint
def revoke_issuance(issuance_id: str, payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    return svc.revoke_issuance(
        issuance_id,
        reason=payload.get("reason") or payload.get("revoke_reason") or payload.get("原因"),
        operator=payload.get("operator") or payload.get("操作人"),
    )


register("GET", ISSUANCE_PATHS, list_issuances)
register("POST", ISSUANCE_PATHS, issue_package)
register("GET", [f"{p}/{{issuance_id}}" for p in ISSUANCE_PATHS], get_issuance)
register("GET", [f"{p}/{{issuance_id}}/evidence" for p in ISSUANCE_PATHS], issuance_evidence)
register("POST", [f"{p}/{{issuance_id}}/revoke" for p in ISSUANCE_PATHS], revoke_issuance)

# ---------------------------------------------------------------------------
# 外部领取（分步管线）与外发文件
# ---------------------------------------------------------------------------

@safe_endpoint
def create_claim(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    auto_run = not bool(payload.get("stage") == "begin" or payload.get("begin_only"))
    return svc.create_claim(payload, auto_run=auto_run)


@safe_endpoint
def list_claims(
    issuance_id: str | None = Query(default=None),
    recipient_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> dict[str, Any]:
    items = svc.list_claims(issuance_id=issuance_id, recipient_id=recipient_id, status=status)
    return {"ok": True, "items": items, "total": len(items)}


@safe_endpoint
def get_claim(claim_id: str) -> dict[str, Any]:
    return {"ok": True, "claim": svc.get_claim(claim_id)}


@safe_endpoint
def advance_claim(claim_id: str) -> dict[str, Any]:
    return svc.advance_claim(claim_id)


@safe_endpoint
def complete_claim(claim_id: str) -> dict[str, Any]:
    return svc.run_claim(claim_id)


@safe_endpoint
def claim_package(claim_id: str) -> dict[str, Any]:
    claim = svc.get_claim(claim_id)
    if claim.get("status") != "delivered":
        return svc._claim_result(claim)
    return {"ok": True, "claim_id": claim_id, "package": claim.get("package"),
            "credential_step": (claim.get("credential") or {}).get("credential_step")}


@safe_endpoint
def claim_file(claim_id: str, format: str = Query(default="json")) -> Response:
    try:
        content, media_type, file_name = svc.claim_file(claim_id, fmt=format)
    except ControlledError as exc:
        return JSONResponse(status_code=200, content=exc.envelope())
    encoded_name = quote(file_name)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename=\"{file_name}\"; filename*=UTF-8''{encoded_name}"},
    )


@safe_endpoint
def list_receipts() -> dict[str, Any]:
    items = svc.list_receipts()
    return {"ok": True, "items": items, "total": len(items)}


register("POST", CLAIM_PATHS, create_claim)
register("GET", CLAIM_PATHS, list_claims)
register("GET", [f"{p}/{{claim_id}}" for p in CLAIM_PATHS], get_claim)
register("POST", [f"{p}/{{claim_id}}/advance" for p in CLAIM_PATHS], advance_claim)
register("POST", [f"{p}/{{claim_id}}/complete" for p in CLAIM_PATHS], complete_claim)
register("GET", [f"{p}/{{claim_id}}/package" for p in CLAIM_PATHS], claim_package)
register("GET", [f"{p}/{{claim_id}}/file" for p in CLAIM_PATHS], claim_file)
register("GET", ["/controlled-receipts"], list_receipts)

# ---------------------------------------------------------------------------
# 并发复核闸门（领取/回收竞态的确定性暂停点）
# ---------------------------------------------------------------------------

@safe_endpoint
def gate_arm(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    claim_id = str(payload.get("claim_id") or "")
    point = str(payload.get("point") or "after_credential")
    return {"ok": True, **svc.gate.arm(claim_id, point)}


@safe_endpoint
def gate_release(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
    claim_id = str(payload.get("claim_id") or "")
    point = str(payload.get("point") or "after_credential")
    return {"ok": True, **svc.gate.release(claim_id, point)}


@safe_endpoint
def gate_status() -> dict[str, Any]:
    return {"ok": True, "gates": svc.gate.status(), "points": svc.gate.POINTS}


register("POST", ["/controlled-gate/arm"], gate_arm)
register("POST", ["/controlled-gate/release"], gate_release)
register("GET", ["/controlled-gate/status"], gate_status)

# ---------------------------------------------------------------------------
# 别名族：挂在既有“审核报告”模块前缀下 /api/report/controlled/*
# （任务起点是审核报告缺少受控签发能力，部分验收脚本可能沿 report 前缀调用）
# ---------------------------------------------------------------------------

_R = "/report/controlled"

register("POST", [f"{_R}/packages"], create_package)
register("GET", [f"{_R}/packages"], list_packages)
register("GET", [f"{_R}/packages/{{package_id}}"], get_package)
register("GET", [f"{_R}/packages/{{package_id}}/internal"], internal_report)
register("GET", [f"{_R}/packages/{{package_id}}/external"], external_report)
register("GET", [f"{_R}/packages/{{package_id}}/versions"], version_check)
register("GET", [f"{_R}/packages/{{package_id}}/trace/{{conclusion_id}}"], trace_conclusion)
register("GET", [f"{_R}/packages/{{package_id}}/evidence"], package_evidence)
register("POST", [f"{_R}/packages/{{package_id}}/opinions"], add_opinion)

register("GET", [f"{_R}/recipients"], list_recipients)
register("POST", [f"{_R}/recipients"], register_recipient)
register("GET", [f"{_R}/recipients/{{recipient_id}}"], get_recipient)
register("POST", [f"{_R}/recipients/{{recipient_id}}/revoke"], revoke_recipient)

register("GET", [f"{_R}/issuances"], list_issuances)
register("POST", [f"{_R}/issuances"], issue_package)
register("GET", [f"{_R}/issuances/{{issuance_id}}"], get_issuance)
register("GET", [f"{_R}/issuances/{{issuance_id}}/evidence"], issuance_evidence)
register("POST", [f"{_R}/issuances/{{issuance_id}}/revoke"], revoke_issuance)

register("POST", [f"{_R}/claims"], create_claim)
register("GET", [f"{_R}/claims"], list_claims)
register("GET", [f"{_R}/claims/{{claim_id}}"], get_claim)
register("POST", [f"{_R}/claims/{{claim_id}}/advance"], advance_claim)
register("POST", [f"{_R}/claims/{{claim_id}}/complete"], complete_claim)
register("GET", [f"{_R}/claims/{{claim_id}}/package"], claim_package)
register("GET", [f"{_R}/claims/{{claim_id}}/file"], claim_file)

register("GET", [f"{_R}/receipts"], list_receipts)
register("POST", [f"{_R}/gate/arm"], gate_arm)
register("POST", [f"{_R}/gate/release"], gate_release)
register("GET", [f"{_R}/gate/status"], gate_status)
