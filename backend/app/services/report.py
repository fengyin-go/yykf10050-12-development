"""审核报告领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

在通用报告状态流转之外，本服务还承载“受控报告包”工作流：按保密权限向
外部接收方签发分范围材料、分步领取、权限回收竞态留痕、保密意见补录与
结论依据回查。具体实现委托给 :mod:`app.services.controlled_package`。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.controlled_package import controlled_package_service
from app.services.controlled_security import ControlledError


class ReportService(BaseModuleService):
    MODULE = "report"
    ENTITY = "审核报告"
    OPERATION_TERM = "报告确认"
    ACTION_HOLD = None
    LIST_FIELDS = ["报告编号", "合同编号", "风险汇总", "建议措施", "负责人", "附注"]
    REQUIRED_FIELDS = ["报告编号", "合同编号", "风险汇总"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"报告确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    #: 受控报告包工作流动作词 -> ControlledPackageService 方法。
    CONTROLLED_ACTIONS = {
        "生成受控报告包": "create_package",
        "新建受控报告包": "create_package",
        "签发受控报告包": "issue_package",
        "受控签发": "issue_package",
        "签发受控包": "issue_package",
        "外部领取": "create_claim",
        "受控领取": "create_claim",
        "领取受控包": "create_claim",
        "发起领取": "create_claim",
        "回收接收权限": "revoke_recipient",
        "回收权限": "revoke_recipient",
        "回收签发": "revoke_issuance",
        "回收受控包": "revoke_issuance",
        "补录保密意见": "add_opinion",
        "新增保密意见": "add_opinion",
        "补充保密意见": "add_opinion",
        "回查内外版本": "version_check",
        "回查签发证据": "get_issuance_evidence",
    }

    def run_action(
        self,
        entry_id: int,
        action: str,
        params: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        if action in self.CONTROLLED_ACTIONS:
            return self._run_controlled_action(entry_id, action, params or {})
        return super().run_action(entry_id, action, params)

    def _run_controlled_action(
        self,
        entry_id: int,
        action: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str]:
        try:
            result = controlled_package_service.dispatch_workflow(action, entry_id, params)
        except ControlledError as exc:
            # 通用动作回执约定：(None, 安全消息)；失败回执仍可在受控台账回查。
            return None, exc.message
        if isinstance(result, dict):
            message = result.get("message") or f"受控报告包动作「{action}」已完成"
            return result, str(message)
        return {"result": result}, f"受控报告包动作「{action}」已完成"
