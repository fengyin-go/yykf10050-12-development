"""别名模块：受控报告包服务（业务上也常称“受控报告/报告包”）。

实现统一在 :mod:`app.services.controlled_package`，这里仅提供
``ControlledReportService`` / ``controlled_report_service`` 等兼容名称。
"""
from __future__ import annotations

from app.services.controlled_package import (
    CREDENTIAL_STEP_CODE,
    PIPELINE_STEPS,
    ControlledPackageService,
    PipelineGate,
    controlled_package_service,
)
from app.services.controlled_security import (
    SECRET_MARKER,
    ControlledError,
    SecretLeakError,
)

ControlledReportService = ControlledPackageService
controlled_report_service = controlled_package_service

__all__ = [
    "ControlledPackageService",
    "ControlledReportService",
    "controlled_package_service",
    "controlled_report_service",
    "PipelineGate",
    "PIPELINE_STEPS",
    "CREDENTIAL_STEP_CODE",
    "ControlledError",
    "SecretLeakError",
    "SECRET_MARKER",
]
