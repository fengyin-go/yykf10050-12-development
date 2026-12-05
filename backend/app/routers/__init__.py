"""业务路由汇总：受控报告包路由先于通用资源路由注册，避免动态路径抢先匹配。"""
from __future__ import annotations

from app.routers import controlled, resource

ROUTERS = [controlled, resource]
