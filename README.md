# 合同审查台

本地NLP模型根据合同条款段落判断风险级别与缺失条款，展示判断依据并将模糊条款交给人工复核。

界面使用 Vue 3 + Vite + TypeScript，服务使用 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 合同登记 | `contract` | 合同 | 合同编号、合同名称、签约主体 |
| 条款抽取 | `clause` | 条款 | 条款编号、条款内容、条款分类 |
| 风险模型 | `risk_model` | 风险模型 | 模型版本、训练样本、准确率值 |
| 风险评估 | `risk_result` | 风险评估 | 评估编号、条款编号、风险等级 |
| 人工复核 | `review` | 人工复核 | 复核编号、原评估结果、复核意见 |
| 条款模板 | `template` | 条款模板 | 模板名称、条款分类、标准表述 |
| 缺失条款 | `gap` | 缺失条款 | 合同编号、缺失类型、影响程度 |
| 签约主体 | `party` | 签约主体 | 主体名称、信用等级、历史纠纷 |
| 期限管理 | `deadline` | 期限 | 期限编号、起算日期、截止日期 |
| 修订记录 | `amendment` | 修订记录 | 修订编号、修订内容、修订原因 |
| 关键词库 | `keyword` | 关键词 | 关键词、风险权重、匹配模式 |
| 训练样本 | `train_data` | 训练样本 | 样本编号、条款原文、标注结果 |
| 版本比对 | `compare` | 版本比对 | 比对编号、源版本号、目标版本 |
| 法规库 | `statute` | 法规 | 法规编号、法规名称、发布单位 |
| 纠错反馈 | `feedback` | 纠错 | 纠错编号、原预测项、正确结果 |
| 义务矩阵 | `obligation` | 义务矩阵 | 义务编号、责任主体、义务内容 |
| 违约金条款 | `penalty` | 违约金 | 条款编号、触发条件、计算方式 |
| 历史合同 | `history` | 历史合同 | 合同编号、合同摘要、履行状态 |
| 批量审核 | `batch` | 批量审核 | 批次编号、合同数量、审核进度 |
| 审核报告 | `report` | 审核报告 | 报告编号、合同编号、风险汇总 |

## 受控报告包（保密权限签发 / 外部领取 / 回收追溯）

`report`（审核报告）模块新增“受控报告包”子系统，解决按保密权限向外部接收方
签发材料的问题。核心不变量：

- 保密附件含唯一短语 `XY-SECRET`；一次场景生成**内外两份报告**：
  - 内部版保留保密附件原文、全部结论与依据引用；内部人员用**结论编号**可在
    人工复核（`review`）等模块回查原依据（`GET /api/controlled-packages/{id}/trace/{conclusion_id}`）。
  - 对外版只含**已获准共享的摘要**与**可引用结论**，任何对外对象出厂前递归保密扫描，
    `XY-SECRET` 不会出现在外发包、下载文件、失败回执或错误消息中。
- 签发（`POST /api/controlled-issuances`）为每个接收方冻结一份**分范围快照**
  （`scope.summary_ids/conclusion_ids/items/scope_hash`）；接收方只取得获准说明。
- 领取是分步管线：`requested → authorized（权限核验）→ credential（交付凭据取得）
  → assembled（外发包组装）→ delivered（交付完成）`。交付凭据在 `credential` 步骤
  签发，领取单与签发证据记录规范字段 `credential_step="credential_issued"`、步骤台账
  序号与阅览归属（viewer/recipient/时间/凭据）。
- 回收接收权限（`POST /api/controlled-recipients/{id}/revoke`）立即生效并级联失效
  其名下签发；回收后的新领取在 `authorized` 步骤被拦截，返回带 `outbound_scope` 的
  安全失败回执（`GET /api/controlled-receipts` 可回查外发范围）。
- 领取在途与回收的竞态由确定性闸门复现：`POST /api/controlled-gate/arm`
  （`point=after_credential|before_authorized|...`）、轮询 `GET /api/controlled-gate/status`、
  `POST /api/controlled-gate/release`。凭据取得早于回收时，在途交付按合法凭据完成，
  证据记录 `race.ordering=credential_before_revocation`；回收先于凭据时领取失败且无凭据。
- 内部法务补录保密意见（`POST /api/controlled-packages/{id}/opinions`）只升内部版本
  （`internal.version` 递增）；对外报告快照版本与哈希不变，既有签发范围与已交付文件
  不混入新意见（`GET .../versions` 校验隔离）。

主要接口（同时挂有 `/api/controlled-reports/*`、`/api/report-controlled/packages/*`
等别名；通用动作通道 `POST /api/report/{id}/actions` 也接受
`签发受控报告包 / 外部领取 / 回收接收权限 / 补录保密意见` 等动作词与 `params`）：

```text
POST   /api/controlled-packages                 生成内外两份报告（载荷含附件/摘要/结论/意见）
GET    /api/controlled-packages                报告包列表（安全摘要）
GET    /api/controlled-packages/{id}           报告包聚合（内部管理）
GET    /api/controlled-packages/{id}/internal  内部报告（含依据解析，内部可见密文）
GET    /api/controlled-packages/{id}/external  对外报告（保密扫描，无 XY-SECRET）
GET    /api/controlled-packages/{id}/versions 内外版本与意见隔离回查
GET    /api/controlled-packages/{id}/trace/{cid}  结论编号 -> 复核原依据
GET    /api/controlled-packages/{id}/evidence  包级签发证据（实际引用清单）
POST   /api/controlled-packages/{id}/opinions  补录保密意见（仅内部升版）
GET/POST /api/controlled-recipients            外部接收方登记/列表
POST   /api/controlled-recipients/{id}/revoke  回收接收权限
GET/POST /api/controlled-issuances             签发记录列表/签发（冻结范围）
GET    /api/controlled-issuances/{id}/evidence 签发证据（引用、领取步骤、竞态顺序、归属）
POST   /api/controlled-issuances/{id}/revoke   回收单条签发
POST   /api/controlled-claims                  领取（默认跑完全流程；stage:"begin" 仅受理）
GET    /api/controlled-claims                  领取单列表
GET    /api/controlled-claims/{id}             领取单（步骤台账/凭据/回执/竞态评估）
POST   /api/controlled-claims/{id}/advance     推进一个管线步骤
POST   /api/controlled-claims/{id}/complete    执行到交付完成
GET    /api/controlled-claims/{id}/package     该次领取的对外包对象
GET    /api/controlled-claims/{id}/file?format=md|json  下载外发文件（失败返回安全回执）
GET    /api/controlled-receipts                全部失败回执
POST   /api/controlled-gate/arm|release, GET /api/controlled-gate/status  竞态闸门
```

前端工作台左侧新增「受控报告包」页面（`/controlled`），可载入 S11 示例场景、
生成报告、登记接收方、签发、分步领取/闸门竞态演练、回收、补录意见并回查证据。

验收测试：`cd backend && .venv/bin/pytest tests/test_controlled_scenario.py -v`
（13 个场景用例，含线程竞态与 FastAPI TestClient 全 HTTP 保密扫描；
全量 `pytest tests/` 共 21 个用例）。

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 各模块的校验和状态流转位于对应的服务文件中。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。
