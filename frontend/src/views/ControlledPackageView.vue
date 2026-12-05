<template>
  <section class="page controlled-page" data-testid="controlled-package-view">
    <header class="page-head">
      <div>
        <h2>受控报告包</h2>
        <p class="page-desc">
          按保密权限向外部接收方签发分范围报告包：获准摘要与可引用结论可共享，保密原文仅留内部追溯；
          领取分步留痕，权限回收即时拦截，补录保密意见不混入外发版本。
        </p>
      </div>
      <div class="page-actions">
        <button class="btn" type="button" data-testid="load-demo" @click="loadDemoScenario">
          载入 S11 示例场景
        </button>
        <button class="btn primary" type="button" data-testid="create-package" :disabled="busy" @click="createPackage">
          {{ busy ? '处理中…' : '生成内外报告' }}
        </button>
      </div>
    </header>

    <p v-if="message" class="notice ok" data-testid="cp-message">{{ message }}</p>
    <p v-if="error" class="notice err" data-testid="cp-error">{{ error }}</p>

    <!-- 1. 场景载荷 -->
    <div class="card">
      <h3>1. 报告场景载荷（JSON）</h3>
      <p class="hint">
        保密附件内容中可放置唯一短语 <code>XY-SECRET</code>；后端保证它只出现在内部视图，
        不会进入对外报告、外发文件或失败回执。
      </p>
      <textarea v-model="scenarioJson" class="json-editor" rows="16" data-testid="scenario-json"></textarea>
    </div>

    <!-- 2. 当前报告包 -->
    <div v-if="packageId" class="card" data-testid="package-panel">
      <h3>2. 内外报告与版本回查 <span class="mono">{{ packageId }}</span></h3>
      <div class="stat-row">
        <article class="stat-card"><span class="stat-label">内部版本</span><strong class="stat-value">{{ versions.internal?.version ?? '—' }}</strong></article>
        <article class="stat-card"><span class="stat-label">对外版本</span><strong class="stat-value">{{ versions.external?.version ?? '—' }}</strong></article>
        <article class="stat-card"><span class="stat-label">保密意见数</span><strong class="stat-value">{{ versions.internal?.opinion_count ?? '—' }}</strong></article>
        <article class="stat-card">
          <span class="stat-label">对外件保密扫描</span>
          <strong class="stat-value">
            <span :class="externalLeak ? 'badge bad' : 'badge good'">{{ externalLeak ? '检出短语' : '未检出' }}</span>
          </strong>
        </article>
      </div>
      <div class="btn-row">
        <button class="btn" type="button" @click="refreshExternal">刷新对外报告</button>
        <button class="btn" type="button" @click="refreshInternal">刷新内部报告</button>
        <button class="btn" type="button" @click="refreshVersions">版本回查</button>
        <button class="btn" type="button" @click="loadPackageEvidence">包级证据</button>
      </div>

      <div class="trace-bar">
        <input v-model="traceConclusionId" placeholder="输入结论编号，如 CONC-001" data-testid="trace-input" />
        <button class="btn primary" type="button" @click="doTrace">用结论编号回查复核原依据</button>
        <span v-if="traceResult" class="trace-result">
          依据来源：<b>{{ traceResult.basis?.source_label || traceResult.basis?.source }}</b>
          <span v-if="traceResult.basis?.traceable" class="badge good">已追溯</span>
        </span>
      </div>
      <pre v-if="traceResult" class="json-pre" data-testid="trace-json">{{ pretty(traceResult.basis) }}</pre>

      <div class="opinion-bar">
        <input v-model="opinionAuthor" placeholder="提交人（内部法务）" class="opinion-author" />
        <input v-model="opinionContent" placeholder="补录新的保密意见内容（仅进入内部版本）" data-testid="opinion-input" />
        <button class="btn primary" type="button" data-testid="add-opinion" @click="addOpinion">补录保密意见</button>
      </div>

      <details open>
        <summary>对外报告（每个接收方唯一可共享的说明）</summary>
        <pre class="json-pre" data-testid="external-json">{{ pretty(externalReport) }}</pre>
      </details>
      <details>
        <summary>内部报告（含保密附件与结论依据，仅内部）</summary>
        <pre class="json-pre secret" data-testid="internal-json">{{ pretty(internalReport) }}</pre>
      </details>
      <details>
        <summary>版本隔离回查结果</summary>
        <pre class="json-pre">{{ pretty(versions) }}</pre>
      </details>
      <details>
        <summary>包级签发证据（实际引用了什么）</summary>
        <pre class="json-pre">{{ pretty(packageEvidence) }}</pre>
      </details>
    </div>

    <!-- 3. 接收方 -->
    <div class="card">
      <h3>3. 外部接收方与保密权限</h3>
      <div class="analysis-form">
        <label>接收方名称<input v-model="recipientForm.name" placeholder="如：启明律师事务所" data-testid="recipient-name" /></label>
        <label>联系方式<input v-model="recipientForm.contact" placeholder="邮箱/电话" /></label>
        <label>保密权限<input v-model="recipientForm.permission" placeholder="external" /></label>
        <button class="btn primary" type="button" data-testid="register-recipient" @click="registerRecipient">登记接收方</button>
        <button class="btn" type="button" @click="loadRecipients">刷新列表</button>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>接收方编号</th><th>名称</th><th>权限</th><th>资格状态</th><th>回收原因/时间</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="r in recipients" :key="r.recipient_id" :data-testid="`recipient-row-${r.recipient_id}`">
              <td class="mono">{{ r.recipient_id }}</td>
              <td>{{ r.name }}</td>
              <td>{{ r.permission }}</td>
              <td><span :class="r.eligibility === 'active' ? 'badge good' : 'badge bad'">{{ r.status }}</span></td>
              <td>{{ r.revoke_reason || '—' }}<br /><span class="muted">{{ r.revoked_at || '' }}</span></td>
              <td class="row-actions">
                <button v-if="r.eligibility === 'active'" class="link" type="button"
                  :data-testid="`revoke-recipient-${r.recipient_id}`" @click="revokeRecipient(r)">回收权限</button>
                <button class="link" type="button" @click="selectRecipient(r)">选为签发对象</button>
              </td>
            </tr>
            <tr v-if="!recipients.length"><td colspan="6" class="empty-state">暂无接收方</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 4. 签发 -->
    <div class="card">
      <h3>4. 签发受控报告包（冻结接收方可见范围）</h3>
      <div class="analysis-form">
        <label>报告包
          <select v-model="issueForm.package_id">
            <option value="" disabled>选择当前/已生成包</option>
            <option v-for="p in packages" :key="p.package_id" :value="p.package_id">{{ p.report_no }} · {{ p.title }}</option>
          </select>
        </label>
        <label>接收方
          <select v-model="issueForm.recipient_id">
            <option value="" disabled>选择接收方</option>
            <option v-for="r in recipients" :key="r.recipient_id" :value="r.recipient_id">{{ r.name }}（{{ r.status }}）</option>
          </select>
        </label>
        <label>限定结论编号（逗号分隔，留空=全部获准）
          <input v-model="issueForm.conclusion_ids" placeholder="CONC-001,CONC-002" />
        </label>
        <button class="btn primary" type="button" data-testid="issue" @click="issuePackage">签发</button>
        <button class="btn" type="button" @click="loadIssuances">刷新签发记录</button>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>签发单号</th><th>报告</th><th>接收方</th><th>范围</th><th>授权状态</th><th>交付次数</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="i in issuances" :key="i.issuance_id">
              <td class="mono">{{ i.issuance_id }}</td>
              <td>{{ i.report_no }}</td>
              <td>{{ i.recipient_name }}</td>
              <td>摘要 {{ i.scope?.summary_ids?.length ?? 0 }} / 结论 {{ i.scope?.conclusion_ids?.length ?? 0 }}<br /><span class="muted mono">{{ i.scope_hash }}</span></td>
              <td><span :class="i.authorization_status === 'active' ? 'badge good' : 'badge bad'">{{ i.authorization_status }}</span></td>
              <td>{{ i.delivery_count }}</td>
              <td class="row-actions">
                <button class="link" type="button" @click="selectIssuance(i)">选为领取对象</button>
                <button class="link" type="button" @click="loadIssuanceEvidence(i.issuance_id)">证据</button>
                <button v-if="i.authorization_status === 'active'" class="link danger" type="button" @click="revokeIssuance(i)">回收签发</button>
              </td>
            </tr>
            <tr v-if="!issuances.length"><td colspan="7" class="empty-state">暂无签发记录</td></tr>
          </tbody>
        </table>
      </div>
      <pre v-if="issuanceEvidence" class="json-pre" data-testid="issuance-evidence-json">{{ pretty(issuanceEvidence) }}</pre>
    </div>

    <!-- 5. 领取与竞态 -->
    <div class="card">
      <h3>5. 外部领取、凭据步骤与回收竞态</h3>
      <div class="analysis-form">
        <label>签发记录
          <select v-model="claimForm.issuance_id">
            <option value="" disabled>选择签发记录</option>
            <option v-for="i in issuances" :key="i.issuance_id" :value="i.issuance_id">{{ i.issuance_id }} · {{ i.recipient_name }} · {{ i.authorization_status }}</option>
          </select>
        </label>
        <label>阅览人
          <input v-model="claimForm.viewer" placeholder="外部领取人身份" />
        </label>
        <button class="btn primary" type="button" data-testid="claim-auto" @click="claimAuto">自动领取（全流程）</button>
        <button class="btn" type="button" data-testid="claim-begin" @click="claimBegin">分步：仅受理</button>
        <button class="btn" type="button" data-testid="claim-advance" @click="claimAdvance">推进下一步</button>
        <button class="btn" type="button" data-testid="claim-complete" @click="claimComplete">执行到完成</button>
      </div>

      <div class="gate-bar">
        <span class="gate-title">并发复核闸门：</span>
        <input v-model="gateClaimId" placeholder="领取单编号 CLM-…" class="mono" data-testid="gate-claim-id" />
        <select v-model="gatePoint" data-testid="gate-point">
          <option value="before_authorized">before_authorized（权限核验前）</option>
          <option value="after_authorized">after_authorized（核验后）</option>
          <option value="after_credential" selected>after_credential（交付凭据取得后）</option>
          <option value="after_assembled">after_assembled（组装后）</option>
        </select>
        <button class="btn" type="button" data-testid="gate-arm" @click="gateArm">布防（管线到此暂停）</button>
        <button class="btn" type="button" data-testid="gate-release" @click="gateRelease">放行</button>
        <button class="btn ghost" type="button" @click="loadGateStatus">查看闸门</button>
      </div>
      <p class="hint">竞态演练：先「分步：仅受理」拿到领取单号并填入闸门，在 <code>after_credential</code> 布防后「执行到完成」，
        待状态显示到达闸门，再到第 3/4 节回收权限，最后「放行」；台账会记录交付凭据取得步骤与回收的先后顺序。</p>

      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>领取单</th><th>签发</th><th>状态</th><th>凭据步骤</th><th>竞态顺序</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="c in claims" :key="c.claim_id" :data-testid="`claim-row-${c.claim_id}`">
              <td class="mono">{{ c.claim_id }}</td>
              <td class="mono">{{ c.issuance_id }}</td>
              <td><span :class="claimStatusClass(c.status)">{{ c.status }}</span></td>
              <td class="mono">{{ c.credential?.credential_step || '—' }}</td>
              <td>{{ c.race?.ordering || '—' }}</td>
              <td class="row-actions">
                <button class="link" type="button" @click="showClaim(c.claim_id)">查看</button>
                <a v-if="c.status === 'delivered'" class="link" :href="controlledApi.claimFileUrl(c.claim_id, 'md')" target="_blank" rel="noreferrer">下载MD</a>
                <button v-if="c.status === 'open'" class="link" type="button" @click="gateClaimId = c.claim_id; claimForm.issuance_id = c.issuance_id">填入闸门</button>
              </td>
            </tr>
            <tr v-if="!claims.length"><td colspan="6" class="empty-state">暂无领取单</td></tr>
          </tbody>
        </table>
      </div>
      <pre v-if="lastClaim" class="json-pre" data-testid="last-claim-json">{{ pretty(lastClaim) }}</pre>
    </div>

    <!-- 6. 失败回执 -->
    <div class="card">
      <h3>6. 失败回执（可回查外发范围，且不含保密短语）</h3>
      <div class="btn-row"><button class="btn" type="button" data-testid="load-receipts" @click="loadReceipts">刷新回执</button></div>
      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>回执号</th><th>错误码</th><th>步骤</th><th>签发范围</th><th>时间</th></tr></thead>
          <tbody>
            <tr v-for="r in receipts" :key="r.receipt_id">
              <td class="mono">{{ r.receipt_id }}</td>
              <td><span class="badge bad">{{ r.code }}</span></td>
              <td>{{ r.step || '—' }}</td>
              <td class="mono small">{{ r.outbound_scope?.issuance_id || '—' }}<br />结论 {{ (r.outbound_scope?.conclusion_ids || []).join(', ') || '—' }}</td>
              <td class="muted small">{{ r.at }}</td>
            </tr>
            <tr v-if="!receipts.length"><td colspan="5" class="empty-state">暂无失败回执</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { createEntry } from '@/api/backend-service'
import { controlledApi } from '@/api/controlled'

const MARKER = 'XY-SECRET'

const busy = ref(false)
const message = ref('')
const error = ref('')

const scenarioJson = ref(defaultScenario())
const packageId = ref('')
const packages = ref<any[]>([])
const externalReport = ref<any>(null)
const internalReport = ref<any>(null)
const versions = ref<any>({})
const packageEvidence = ref<any>(null)
const traceResult = ref<any>(null)
const traceConclusionId = ref('CONC-001')
const opinionAuthor = ref('内部法务')
const opinionContent = ref('')

const recipients = ref<any[]>([])
const recipientForm = ref({ name: '', contact: '', permission: 'external' })

const issuances = ref<any[]>([])
const issuanceEvidence = ref<any>(null)
const issueForm = ref({ package_id: '', recipient_id: '', conclusion_ids: '' })

const claims = ref<any[]>([])
const lastClaim = ref<any>(null)
const claimForm = ref({ issuance_id: '', viewer: '' })
const receipts = ref<any[]>([])

const gateClaimId = ref('')
const gatePoint = ref('after_credential')
const gateStatusList = ref<any[]>([])

const externalLeak = computed(() =>
  externalReport.value ? JSON.stringify(externalReport.value).includes(MARKER) : false,
)

function defaultScenario(): string {
  return JSON.stringify({
    report_no: 'REPO-S11-DEMO',
    title: 'S11 分范围风险报告（示例）',
    operator: '法务负责人',
    attachment: {
      title: '保密附件原文',
      content: `保密附件正文：关键安排包含唯一短语 ${MARKER}，仅限内部追溯，严禁外发。`,
    },
    summaries: [
      { id: 'SUM-001', text: '违约金条款风险等级为高，建议下调封顶比例。', approved: true },
      { id: 'SUM-002', text: '内部谈判底线与让步空间，未获准共享。', approved: false },
    ],
    conclusions: [
      { id: 'CONC-001', text: '违约金封顶过高，存在司法调减风险（可引用结论）。', basis_ref: 'REVI-DEMO-001' },
      { id: 'CONC-002', text: '缺少不可抗力约定，建议补充（可引用结论）。', basis_ref: 'REVI-DEMO-001' },
    ],
    opinions: [{ author: '内部法务', content: '初始保密意见：该原文按保密材料管理。' }],
  }, null, 2)
}

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

function flash(text: string, isError = false) {
  if (isError) {
    error.value = text
    message.value = ''
  } else {
    message.value = text
    error.value = ''
  }
}

async function run(action: () => Promise<any>, okText?: string): Promise<any | null> {
  busy.value = true
  error.value = ''
  try {
    const result = await action()
    if (okText) message.value = okText
    return result
  } catch (e) {
    flash(e instanceof Error ? e.message : '请求失败', true)
    return null
  } finally {
    busy.value = false
  }
}

async function loadDemoScenario() {
  // 先在既有“人工复核”模块登记一条带保密原文的依据，使结论编号可回查。
  const tag = Math.random().toString(36).slice(2, 8).toUpperCase()
  const reviewNo = `REVI-DEMO-${tag}`
  const review = await run(() => createEntry('review', {
    复核编号: reviewNo,
    原评估结果: `RISK-DEMO-${tag} 违约金风险评估`,
    复核意见: `复核确认合同原文含保密安排 ${MARKER}，结论 CONC-001 引用该依据。`,
    最终结论: '高风险结论成立，建议调整违约金条款',
    负责人: '法务复核员',
    附注: '保密',
  }))
  if (!review) return
  const payload = JSON.parse(defaultScenario())
  payload.report_no = `REPO-DEMO-${tag}`
  payload.attachment.content = `保密附件原文（${tag}）：唯一追踪短语 ${MARKER}，严禁外发。`
  payload.conclusions.forEach((c: any) => { c.basis_ref = reviewNo })
  scenarioJson.value = JSON.stringify(payload, null, 2)
  flash('示例场景已载入（含人工复核依据），点击「生成内外报告」')
}

async function createPackage() {
  let payload: any
  try {
    payload = JSON.parse(scenarioJson.value)
  } catch {
    flash('场景载荷不是合法 JSON', true)
    return
  }
  const res = await run(() => controlledApi.createPackage(payload), '内外报告已生成')
  if (!res) return
  packageId.value = res.package_id
  issueForm.value.package_id = res.package_id
  await Promise.all([loadPackages(), refreshExternal(), refreshVersions(), loadRecipients(), loadIssuances()])
}

async function loadPackages() {
  const res = await controlledApi.listPackages().catch(() => null)
  if (res) packages.value = res.items || []
}

async function refreshExternal() {
  if (!packageId.value) return
  const res = await run(() => controlledApi.externalReport(packageId.value))
  if (res) externalReport.value = res.report
}

async function refreshInternal() {
  if (!packageId.value) return
  const res = await run(() => controlledApi.internalReport(packageId.value))
  if (res) internalReport.value = res.report
}

async function refreshVersions() {
  if (!packageId.value) return
  const res = await run(() => controlledApi.versions(packageId.value))
  if (res) versions.value = res
}

async function loadPackageEvidence() {
  if (!packageId.value) return
  const res = await run(() => controlledApi.packageEvidence(packageId.value))
  if (res) packageEvidence.value = res
}

async function doTrace() {
  if (!packageId.value || !traceConclusionId.value.trim()) return
  const res = await run(() => controlledApi.trace(packageId.value, traceConclusionId.value.trim()))
  if (res) traceResult.value = res
}

async function addOpinion() {
  if (!packageId.value || !opinionContent.value.trim()) {
    flash('请填写保密意见内容', true)
    return
  }
  const res = await run(
    () => controlledApi.addOpinion(packageId.value, opinionContent.value.trim(), opinionAuthor.value || '内部法务'),
    '保密意见已补录：仅内部版本升版，对外版本保持不变',
  )
  if (res) {
    opinionContent.value = ''
    await refreshVersions()
    await refreshExternal()
  }
}

async function loadRecipients() {
  const res = await controlledApi.listRecipients().catch(() => null)
  if (res) recipients.value = res.items || []
}

async function registerRecipient() {
  if (!recipientForm.value.name.trim()) {
    flash('请填写接收方名称', true)
    return
  }
  const res = await run(() => controlledApi.registerRecipient({ ...recipientForm.value }), '接收方已登记')
  if (res) {
    recipientForm.value.name = ''
    await loadRecipients()
    issueForm.value.recipient_id = res.recipient_id
  }
}

function selectRecipient(r: any) {
  issueForm.value.recipient_id = r.recipient_id
  flash(`已选择接收方：${r.name}`)
}

async function revokeRecipient(r: any) {
  const reason = window.prompt(`回收接收方「${r.name}」的权限原因：`, '人工复核回收接收权限')
  if (reason === null) return
  const res = await run(() => controlledApi.revokeRecipient(r.recipient_id, reason || '人工复核回收'), '接收权限已回收')
  if (res) await loadRecipients()
}

async function loadIssuances() {
  const res = await controlledApi.listIssuances().catch(() => null)
  if (res) issuances.value = res.items || []
}

function selectIssuance(i: any) {
  claimForm.value.issuance_id = i.issuance_id
  issueForm.value.package_id = i.package_id
  if (!packageId.value) packageId.value = i.package_id
  flash(`已选择签发记录：${i.issuance_id}`)
}

async function issuePackage() {
  if (!issueForm.value.package_id || !issueForm.value.recipient_id) {
    flash('请选择报告包与接收方', true)
    return
  }
  const payload: any = {
    package_id: issueForm.value.package_id,
    recipient_id: issueForm.value.recipient_id,
  }
  const ids = issueForm.value.conclusion_ids.split(',').map((s) => s.trim()).filter(Boolean)
  if (ids.length) payload.conclusion_ids = ids
  const res = await run(() => controlledApi.issue(payload), '受控报告包已签发')
  if (res) {
    await loadIssuances()
    claimForm.value.issuance_id = res.issuance_id
  }
}

async function revokeIssuance(i: any) {
  const reason = window.prompt(`回收签发「${i.issuance_id}」的原因：`, '人工复核回收受控包签发')
  if (reason === null) return
  const res = await run(() => controlledApi.revokeIssuance(i.issuance_id, reason || '人工复核回收'), '签发已回收')
  if (res) await loadIssuances()
}

async function loadIssuanceEvidence(id: string) {
  const res = await run(() => controlledApi.issuanceEvidence(id))
  if (res) issuanceEvidence.value = res
}

async function loadClaims() {
  const res = await controlledApi.listClaims().catch(() => null)
  if (res) claims.value = res.items || []
}

async function claimAuto() {
  if (!claimForm.value.issuance_id) return flash('请选择签发记录', true)
  const res = await run(() => controlledApi.createClaim({ ...claimForm.value }))
  if (res) {
    lastClaim.value = res
    await loadClaims()
    await loadIssuances()
  }
}

async function claimBegin() {
  if (!claimForm.value.issuance_id) return flash('请选择签发记录', true)
  const res = await run(() => controlledApi.beginClaim({ ...claimForm.value }), '领取请求已受理（停在第一步）')
  if (res) {
    lastClaim.value = res
    gateClaimId.value = res.claim_id
    await loadClaims()
  }
}

async function claimAdvance() {
  if (!gateClaimId.value) return flash('请填写/选择领取单编号', true)
  const res = await run(() => controlledApi.advanceClaim(gateClaimId.value))
  if (res) {
    lastClaim.value = res
    await loadClaims()
    await loadIssuances()
  }
}

async function claimComplete() {
  const cid = gateClaimId.value || claims.value.find((c) => c.issuance_id === claimForm.value.issuance_id && c.status === 'open')?.claim_id
  if (!cid) return flash('没有可执行的领取单（先「分步：仅受理」或填写领取单号）', true)
  gateClaimId.value = cid
  const res = await run(() => controlledApi.completeClaim(cid))
  if (res) {
    lastClaim.value = res
    await loadClaims()
    await loadIssuances()
  }
}

async function showClaim(id: string) {
  const res = await run(() => controlledApi.getClaim(id))
  if (res) lastClaim.value = { ok: true, claim: res.claim }
}

async function loadReceipts() {
  const res = await controlledApi.listReceipts().catch(() => null)
  if (res) receipts.value = res.items || []
}

async function gateArm() {
  if (!gateClaimId.value.trim()) return flash('请填写领取单编号', true)
  const res = await run(() => controlledApi.gateArm(gateClaimId.value.trim(), gatePoint.value))
  if (res) flash(`闸门已布防：${gateClaimId.value} @ ${gatePoint.value}`)
}

async function gateRelease() {
  if (!gateClaimId.value.trim()) return flash('请填写领取单编号', true)
  const res = await run(() => controlledApi.gateRelease(gateClaimId.value.trim(), gatePoint.value))
  if (res) flash('闸门已放行')
  await loadGateStatus()
}

async function loadGateStatus() {
  const res = await controlledApi.gateStatus().catch(() => null)
  if (res) gateStatusList.value = res.gates || []
}

function claimStatusClass(status: string): string {
  if (status === 'delivered') return 'badge good'
  if (status === 'failed') return 'badge bad'
  return 'badge warn'
}

onMounted(() => {
  void loadPackages()
  void loadRecipients()
  void loadIssuances()
  void loadClaims()
  void loadReceipts()
  void loadGateStatus()
})
</script>

<style scoped>
.controlled-page .card {
  background: #fff;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
  margin: 14px 0;
}
.controlled-page h3 {
  margin: 0 0 10px;
  font-size: 16px;
}
.mono { font-family: 'IBM Plex Mono', ui-monospace, monospace; font-size: 12px; word-break: break-all; }
.small { font-size: 12px; }
.muted { color: var(--muted); }
.hint { color: var(--muted); font-size: 12.5px; line-height: 1.7; margin: 6px 0 10px; }
.hint code { background: #eef2ee; padding: 1px 5px; border-radius: 4px; }
.json-editor {
  width: 100%;
  box-sizing: border-box;
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  font-size: 12.5px;
  border: 1px solid #9eafa4;
  border-radius: 8px;
  padding: 10px;
  resize: vertical;
  background: #fbfdfb;
}
.json-pre {
  background: #1e293b;
  color: #e2e8f0;
  border-radius: 8px;
  padding: 12px;
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  font-size: 12px;
  line-height: 1.6;
  max-height: 420px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.json-pre.secret { border-left: 4px solid #b42318; }
.btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
.trace-bar, .opinion-bar, .gate-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin: 10px 0;
}
.trace-bar input, .opinion-bar input, .gate-bar input, .gate-bar select {
  padding: 8px 10px;
  border: 1px solid #9eafa4;
  border-radius: 6px;
  font-size: 13px;
  min-height: 40px;
}
.trace-bar input { flex: 1; min-width: 220px; }
.opinion-bar input { flex: 1; min-width: 200px; }
.opinion-author { max-width: 160px; }
.gate-title { font-size: 13px; font-weight: 600; }
.trace-result { font-size: 13px; color: #344e40; }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
}
.badge.good { background: #dcfce7; color: #166534; }
.badge.bad { background: #fee2e2; color: #991b1b; }
.badge.warn { background: #fef9c3; color: #854d0e; }
.notice { padding: 10px 14px; border-radius: 8px; font-size: 13px; }
.notice.ok { background: #e6f4ea; color: #1e6b3a; border: 1px solid #b7dfc4; }
.notice.err { background: #fdecea; color: #b42318; border: 1px solid #f5c2c0; }
.link.danger { color: #b42318; }
details { margin: 8px 0; }
summary { cursor: pointer; font-size: 13.5px; font-weight: 600; padding: 6px 0; }
.analysis-form label { min-width: 160px; }
</style>
