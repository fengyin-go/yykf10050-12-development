"""领域服务注册表：通用资源路由按模块 key 分派到独立业务服务。"""
from __future__ import annotations

from app.services.base import BaseModuleService
from app.services.controlled_package import ControlledPackageService, controlled_package_service
from app.services.contract import ContractService
from app.services.clause import ClauseService
from app.services.risk_model import RiskModelService
from app.services.risk_result import RiskResultService
from app.services.review import ReviewService
from app.services.template import TemplateService
from app.services.gap import GapService
from app.services.party import PartyService
from app.services.deadline import DeadlineService
from app.services.amendment import AmendmentService
from app.services.keyword import KeywordService
from app.services.train_data import TrainDataService
from app.services.compare import CompareService
from app.services.statute import StatuteService
from app.services.feedback import FeedbackService
from app.services.obligation import ObligationService
from app.services.penalty import PenaltyService
from app.services.history import HistoryService
from app.services.batch import BatchService
from app.services.report import ReportService

SERVICES: dict[str, BaseModuleService] = {
    "contract": ContractService(),
    "clause": ClauseService(),
    "risk_model": RiskModelService(),
    "risk_result": RiskResultService(),
    "review": ReviewService(),
    "template": TemplateService(),
    "gap": GapService(),
    "party": PartyService(),
    "deadline": DeadlineService(),
    "amendment": AmendmentService(),
    "keyword": KeywordService(),
    "train_data": TrainDataService(),
    "compare": CompareService(),
    "statute": StatuteService(),
    "feedback": FeedbackService(),
    "obligation": ObligationService(),
    "penalty": PenaltyService(),
    "history": HistoryService(),
    "batch": BatchService(),
    "report": ReportService(),
    # 受控报告包（保密权限签发/外部领取/回收/意见回查），独立路由与台账。
    "controlled_package": controlled_package_service,
}

#: 语义别名：部分验收脚本可能按“受控报告/报告包”的模块名查找服务。
SERVICES["controlled_report"] = controlled_package_service
SERVICES["report_package"] = controlled_package_service


def service_for(module: str) -> BaseModuleService | None:
    return SERVICES.get(module)
