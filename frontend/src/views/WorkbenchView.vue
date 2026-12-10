<template>
  <section class="page" :data-module="meta.key">
    <header class="page-head">
      <div>
        <h2>{{ meta.name }}</h2>
        <p class="page-desc">{{ meta.desc }}</p>
      </div>
      <div class="page-actions">
        <button class="btn primary" data-testid="open-create" type="button" @click="openCreate">
          登记{{ meta.entity }}
        </button>
        <button
          v-if="isPatchModule"
          class="btn primary batch-entry-btn"
          data-testid="start-batch-review"
          type="button"
          :disabled="selectedPatchCount === 0"
          @click="openBatchCreate"
        >
          批量复查选中补丁（{{ selectedPatchCount }}）
        </button>
        <button class="btn" data-testid="export-csv" type="button" @click="exportRows">
          导出CSV清单
        </button>
        <button class="btn" data-testid="export-json" type="button" @click="exportJSON">
          导出JSON
        </button>
        <button class="btn" data-testid="batch-confirm" type="button" @click="batchConfirmAll" :disabled="batchPending === 0">
          批量确认({{ batchPending }})
        </button>
        <button class="btn ghost" data-testid="batch-rollback" type="button" @click="batchRollbackAll" :disabled="confirmedCount === 0">
          批量撤回({{ confirmedCount }})
        </button>
      </div>
    </header>

    <!-- 漏洞记录：接收补丁管理批量复查交接的补丁依据 -->
    <section v-if="isVulnModule" class="vuln-evidence-panel" data-testid="patch-evidence-panel">
      <div class="evidence-panel-head">
        <h3>补丁复查依据（批量交接接收）</h3>
        <span class="panel-sub">审核者按原漏洞范围接收已办理的补丁依据，继续检查并确认结果</span>
      </div>
      <p v-if="!evidenceGroups.length" class="evidence-empty" data-testid="patch-evidence-empty">
        暂无批量交接的补丁依据。在「补丁管理」勾选实际选中的补丁、确定复查批次并提交交接后，依据会按漏洞范围出现在这里。
      </p>
      <article
        v-for="group in evidenceGroups"
        :key="`vuln-group-${group.vulnId ?? 'none'}`"
        class="vuln-evidence-group"
        :data-testid="`vuln-evidence-group-${group.vulnId ?? 'none'}`"
      >
        <header class="vuln-group-head">
          <strong class="mono">{{ group.cve || '未关联CVE' }}</strong>
          <span>受影响包：{{ group.packageName || '—' }}</span>
          <span>严重等级：{{ group.severity || '—' }}</span>
          <span class="badge badge-blue">接收 {{ group.items.length }} 笔补丁依据</span>
          <span
            v-if="confirmedVulns[group.vulnId as number]"
            class="badge badge-green"
            :data-testid="`vuln-review-confirmed-${group.vulnId}`"
          >
            漏洞范围复查已确认（{{ confirmedVulns[group.vulnId as number].at }}）
          </span>
        </header>

        <div
          v-for="ev in group.items"
          :key="ev.id"
          class="evidence-card"
          :data-testid="`patch-evidence-${ev.id}`"
        >
          <div class="evidence-card-main">
            <div class="evidence-line">
              <strong class="mono">{{ ev.patchNo }}</strong>
              <span class="badge badge-green" data-testid="evidence-handover-state">已交接 · 回执 {{ ev.receipt }}</span>
              <span class="badge badge-gray">批次 {{ ev.batchId }}</span>
              <span class="badge badge-gray">复核结果 {{ ev.resultId }}</span>
              <span class="badge" :class="ev.conclusion === '核对通过' ? 'badge-green' : 'badge-yellow'">{{ ev.conclusion }}</span>
            </div>
            <div class="evidence-meta">
              目标版本 {{ ev.targetVersion }} ｜ 办理人 {{ ev.reviewer }} ｜ 复核 {{ ev.reviewedAt }} ｜ 送达 {{ ev.deliveredAt }}
              <template v-if="ev.postDeliveryWithdrawnAt">｜<span class="error-text">补丁于 {{ ev.postDeliveryWithdrawnAt }} 送达后撤回，依据仍保留</span></template>
            </div>
            <p v-if="ev.note" class="evidence-note">复核说明：{{ ev.note }}</p>
            <button
              class="link"
              type="button"
              :aria-expanded="evidenceBasisOpen[ev.id] === true"
              :data-testid="`evidence-basis-toggle-${ev.id}`"
              @click="toggleEvidenceBasis(ev.id)"
            >
              核对该补丁保留本次办理资格的依据
            </button>
            <div v-if="evidenceBasisOpen[ev.id]" class="basis-box" :data-testid="`evidence-basis-${ev.id}`">
              <dl>
                <div><dt>交接提交时补丁状态</dt><dd>{{ ev.basis.patchStatus }}（异常标记 {{ ev.basis.patchAbnormal ? '是' : '否' }}）</dd></div>
                <div><dt>资格判定</dt><dd :class="ev.basis.qualified ? 'basis-ok' : 'basis-bad'">{{ ev.basis.qualified ? '具备资格' : '资格终止' }}：{{ ev.basis.reason }}</dd></div>
                <div><dt>取证时刻</dt><dd class="mono">{{ ev.basis.capturedAt }}</dd></div>
                <div><dt>批量核对资源版本</dt><dd class="mono">{{ ev.resourceVersion }}</dd></div>
                <div><dt>原漏洞范围</dt><dd>{{ ev.scope.map((s) => `${s.cve}/${s.packageName}/${s.severity}`).join('；') }}</dd></div>
                <div v-if="ev.vulnConfirmState === '已确认'"><dt>漏洞侧确认</dt><dd>{{ ev.vulnConfirmState }} · {{ ev.vulnConfirmedAt }}<template v-if="ev.vulnConfirmNote"> · {{ ev.vulnConfirmNote }}</template></dd></div>
              </dl>
            </div>
            <div class="evidence-card-actions">
              <button
                class="btn small"
                type="button"
                :data-testid="`confirm-evidence-${ev.id}`"
                @click="onConfirmEvidence(ev)"
              >
                确认该依据检查结果
              </button>
              <span v-if="ev.vulnConfirmState === '已确认'" class="badge badge-green" :data-testid="`evidence-confirmed-${ev.id}`">
                该依据已确认 · {{ ev.vulnConfirmedAt }}
              </span>
              <span
                v-if="evidenceActionMessages[ev.id]"
                class="evidence-action-msg"
                :class="evidenceActionMessages[ev.id].ok ? 'msg-ok' : 'error-text'"
              >
                {{ evidenceActionMessages[ev.id].text }}
              </span>
            </div>
          </div>
        </div>

        <div class="vuln-confirm-row">
          <input
            v-model="vulnConfirmNote[group.vulnId as number]"
            class="vuln-confirm-input"
            :data-testid="`vuln-confirm-note-${group.vulnId ?? 'none'}`"
            placeholder="按原来的漏洞范围填写继续检查结论（可选）"
          />
          <button
            class="btn primary"
            type="button"
            :data-testid="`confirm-vuln-review-${group.vulnId ?? 'none'}`"
            @click="onConfirmVuln(group.vulnId)"
          >
            按原漏洞范围确认检查结果
          </button>
        </div>
        <p
          v-if="vulnActionMessages[group.vulnId as number]"
          class="evidence-action-msg"
          :class="vulnActionMessages[group.vulnId as number].ok ? 'msg-ok' : 'error-text'"
          data-testid="vuln-evidence-action-message"
        >
          {{ vulnActionMessages[group.vulnId as number].text }}
        </p>
      </article>
    </section>

    <details class="cross-module-panel" v-if="crossModuleData.length">
      <summary>跨模块关联数据</summary>
      <ul class="cross-list">
        <li v-for="item in crossModuleData" :key="item.label">
          <strong>{{ item.label }}</strong>：{{ item.value }}
        </li>
      </ul>
    </details>

    <!-- 补丁管理：已有复查批次入口 -->
    <section v-if="isPatchModule" class="batch-list-panel" data-testid="batch-list-panel">
      <div class="evidence-panel-head">
        <h3>补丁复查批次</h3>
        <span class="panel-sub">确定批次后在此继续复查或查看冲突与已办结果</span>
      </div>
      <p v-if="!batches.length" class="evidence-empty" data-testid="batch-list-empty">
        还没有复查批次：在下方表格勾选实际选中的候选补丁，再点「批量复查选中补丁」并确定批次。
      </p>
      <div class="batch-cards">
        <article
          v-for="b in batches"
          :key="b.id"
          class="batch-card-mini"
          :data-testid="`batch-card-${b.id}`"
        >
          <div class="batch-card-head">
            <strong class="mono" data-testid="batch-list-id">{{ b.id }}</strong>
            <span class="badge" :class="b.status === 'submitted' ? 'badge-green' : 'badge-blue'" :data-testid="`batch-status-${b.id}`">
              {{ b.status === 'submitted' ? '已提交一批结果' : '复查进行中' }}
            </span>
            <span v-if="b.reapplyOf" class="badge badge-yellow" data-testid="batch-reapply-tag">再申请自 {{ b.reapplyOf }}</span>
          </div>
          <div class="batch-card-meta">
            确定于 {{ b.finalizedAt }} ｜ {{ b.items.length }} 条候选 ｜
            已交接 {{ batchDeliveredCount(b) }} ｜ 交接冲突 {{ batchConflictCount(b) }} ｜ 退回 {{ batchReturnedCount(b) }}
          </div>
          <div class="page-actions">
            <RouterLink class="btn primary small" :to="`/patch/batch/${b.id}`" :data-testid="`open-batch-${b.id}`">
              {{ b.status === 'submitted' ? '查看复查结果' : '继续复查' }}
            </RouterLink>
          </div>
        </article>
      </div>
    </section>

    <div class="stat-row">
      <article v-for="item in stats" :key="item.label" class="stat-card">
        <span class="stat-label">{{ item.label }}</span>
        <strong class="stat-value">{{ item.value }}</strong>
      </article>
    </div>

    <p class="status-legend">
      <span v-for="item in statusSummary" :key="item.status" class="legend-item">
        {{ item.status }}：{{ item.count }}
      </span>
    </p>

    <form class="filter-bar" @submit.prevent="reload">
      <label v-for="field in filterFields" :key="field" class="filter-item">
        <span>{{ field }}</span>
        <input v-model="filters[field]" :data-testid="`filter-${field}`" :placeholder="`按${field}检索`" />
      </label>
      <button class="btn" data-testid="query" type="submit">查询</button>
      <button class="btn ghost" data-testid="reset" type="button" @click="resetFilters">重置条件</button>
    </form>

    <div class="table-scroll"><table class="data-table">
      <thead>
        <tr>
          <th v-if="isPatchModule" class="check-col">
            <input
              type="checkbox"
              data-testid="patch-select-all"
              aria-label="全选当前列表补丁"
              :checked="allPatchSelected"
              @change="onSelectAllPatches(($event.target as HTMLInputElement).checked)"
            />
          </th>
          <th v-for="column in meta.fields" :key="column">{{ column }}</th>
          <th>当前状态</th>
          <th>可执行动作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in rows" :key="String(row.id)" :data-testid="`row-${row.id}`" :data-status="String(row.status)">
          <td v-if="isPatchModule" class="check-col">
            <input
              type="checkbox"
              :id="`patch-checkbox-${row.id}`"
              :data-testid="`patch-select-${row.id}`"
              :checked="selectedPatchIds.has(Number(row.id))"
              :aria-label="`选择补丁 ${String(row['补丁编号'] ?? row.id)}`"
              @change="onTogglePatch(Number(row.id), ($event.target as HTMLInputElement).checked)"
            />
          </td>
          <td v-for="column in meta.fields" :key="column">{{ row[column] ?? '—' }}</td>
          <td>{{ row.status }}</td>
          <td class="row-actions">
            <button
              v-for="action in meta.actions"
              :key="action"
              class="link"
              type="button"
              :data-testid="`action-${row.id}-${action}`"
              @click="runAction(action, row)"
            >
              {{ action }}
            </button>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td :colspan="meta.fields.length + (isPatchModule ? 3 : 2)" class="empty-state">
            暂无{{ meta.name }}数据，可先登记{{ meta.entity }}
          </td>
        </tr>
      </tbody>
    </table></div>

    <!-- 确定批次弹窗：只有点击「确定批次」后才创建批次并加载批量核对资源 -->
    <div v-if="showBatchCreate" class="modal-backdrop" data-testid="batch-create-modal" @click.self="closeBatchCreate">
      <form class="modal batch-create-modal" @submit.prevent="confirmCreateBatch">
        <h3>确定补丁复查批次</h3>
        <p class="modal-hint">
          下面是实际勾选的 {{ selectedPatchRows.length }} 条补丁。确定批次后，浏览器才取得用于批量核对的资源，并按各补丁关联的原漏洞范围锁定复查范围。
        </p>
        <ul class="batch-candidate-list">
          <li v-for="row in selectedPatchRows" :key="String(row.id)" :data-testid="`batch-candidate-${row.id}`">
            <div>
              <strong class="mono">{{ row['补丁编号'] }}</strong>
              <span class="candidate-meta">目标版本 {{ row['目标版本'] }} ｜ 应用时刻 {{ row['应用时刻'] }}</span>
            </div>
            <span class="candidate-scope" :class="candidateLink(row).vuln ? 'scope-linked' : 'scope-missing'">
              {{ candidateScopeText(row) }}
            </span>
          </li>
        </ul>
        <p v-if="batchCreateMessage" class="error-text" data-testid="batch-create-message">{{ batchCreateMessage }}</p>
        <div class="page-actions">
          <button class="btn" type="button" data-testid="cancel-create-batch" @click="closeBatchCreate">取消</button>
          <button class="btn primary" data-testid="confirm-create-batch" type="submit" :disabled="creatingBatch">
            {{ creatingBatch ? '正在确定批次…' : '确定批次' }}
          </button>
        </div>
      </form>
    </div>

    <div v-if="showCreate" class="modal-backdrop" data-testid="create-modal">
      <form class="modal" @submit.prevent="submitCreate">
        <h3>登记{{ meta.entity }}</h3>
        <label v-for="field in meta.fields" :key="field" class="create-field">
          <span>{{ field }}</span>
          <input v-model="createValues[field]" :data-testid="`create-${field}`" :required="meta.fields.slice(0, 3).includes(field)" />
        </label>
        <div class="page-actions">
          <button class="btn" type="button" @click="showCreate = false">取消</button>
          <button class="btn primary" data-testid="submit-create" type="submit" :disabled="creating">
            {{ creating ? '提交中…' : '确认登记' }}
          </button>
        </div>
      </form>
    </div>

    <footer class="page-foot">
      <span>共 {{ total }} 条{{ meta.name }}记录</span>
      <span v-if="errorMessage" class="error-text">{{ errorMessage }}</span>
    </footer>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'

import {
  createEntry,
  downloadEntries,
  downloadAllJSON,
  listEntries,
  moduleMeta,
  runAction as applyAction,
  batchConfirm,
  batchRollback,
} from '@/api/local-service'
import { listRows } from '@/data/local-store'
import type { EntryRow } from '@/data/types'
import type { PatchBatch, PatchEvidence } from '@/data/batch-types'
import {
  allEvidence,
  confirmEvidenceReview,
  confirmVulnReviews,
  createBatchFromSelection,
  listBatches,
  loadBatchCheckResource,
  vulnReviewFor,
} from '@/api/patch-batch-service'
import { subscribeBatchStore } from '@/data/batch-store'
import { linkPatchToVuln, returnedItems } from '@/domain/patch-batch'

const props = defineProps<{ moduleKey: string }>()
const router = useRouter()
const meta = moduleMeta(props.moduleKey)
const rows = ref<EntryRow[]>([])
const total = ref(0)
const errorMessage = ref('')
const filters = ref<Record<string, string>>({})
const filterFields = meta.fields.slice(0, 3)
const showCreate = ref(false)
const creating = ref(false)
const createValues = ref<Record<string, string>>({})
const stats = computed(() => [
  { label: meta.metrics[0], value: total.value },
  { label: meta.metrics[1], value: rows.value.filter((row) => row.status === meta.statuses[1]).length },
  {
    label: meta.metrics[2],
    value: rows.value.filter((row) => row.status === (meta.statuses.includes('已确认') ? '已确认' : meta.statuses[meta.statuses.length - 1])).length,
  },
])
const statusSummary = computed(() =>
  meta.statuses.map((status) => ({
    status,
    count: rows.value.filter((row) => String(row.status) === status).length,
  })),
)
const confirmedCount = computed(() => rows.value.filter(r => r.status === '已确认').length)
const batchPending = computed(() => rows.value.filter(r => r.status === '待确认').length)

const isPatchModule = computed(() => meta.key === 'patch')
const isVulnModule = computed(() => meta.key === 'vuln')

// ===== 补丁批量复查：勾选 / 批次弹窗 / 批次列表 =====
const selectedPatchIds = ref<Set<number>>(new Set())
const showBatchCreate = ref(false)
const creatingBatch = ref(false)
const batchCreateMessage = ref('')
const batches = ref<PatchBatch[]>([])
let unsubscribeBatch: (() => void) | null = null

const selectedPatchCount = computed(() => selectedPatchIds.value.size)
const selectedPatchRows = computed(() =>
  rows.value.filter((row) => selectedPatchIds.value.has(Number(row.id))),
)
const allPatchSelected = computed(
  () => rows.value.length > 0 && rows.value.every((row) => selectedPatchIds.value.has(Number(row.id))),
)

function onTogglePatch(id: number, checked: boolean) {
  const next = new Set(selectedPatchIds.value)
  if (checked) next.add(id)
  else next.delete(id)
  selectedPatchIds.value = next
}

function onSelectAllPatches(checked: boolean) {
  selectedPatchIds.value = checked ? new Set(rows.value.map((row) => Number(row.id))) : new Set()
}

function candidateLink(row: EntryRow) {
  return linkPatchToVuln(row, listRows('vuln'))
}
function candidateScopeText(row: EntryRow): string {
  const link = candidateLink(row)
  return link.vuln ? `锁定漏洞范围：${link.scopeLabel}` : '未匹配到漏洞记录（仍可入批，稍后需补关联）'
}

function openBatchCreate() {
  if (selectedPatchIds.value.size === 0) return
  batchCreateMessage.value = ''
  showBatchCreate.value = true
}
function closeBatchCreate() {
  showBatchCreate.value = false
}

async function confirmCreateBatch() {
  const orderedIds = rows.value
    .filter((row) => selectedPatchIds.value.has(Number(row.id)))
    .map((row) => Number(row.id))
  if (orderedIds.length === 0) {
    batchCreateMessage.value = '请先勾选实际要复查的补丁'
    return
  }
  creatingBatch.value = true
  batchCreateMessage.value = ''
  try {
    const result = createBatchFromSelection(orderedIds, '接手人')
    if (!result.ok || !result.batch) {
      batchCreateMessage.value = result.message
      return
    }
    // 关键门禁：确定批次之后才触发批量核对资源的（懒加载）取得
    void loadBatchCheckResource().catch(() => undefined)
    showBatchCreate.value = false
    selectedPatchIds.value = new Set()
    await router.push({ name: 'patch-batch', params: { batchId: result.batch.id } })
  } finally {
    creatingBatch.value = false
  }
}

function batchDeliveredCount(b: PatchBatch): number {
  return b.items.filter((i) => i.handover === 'delivered').length
}
function batchConflictCount(b: PatchBatch): number {
  return b.items.filter((i) => i.handover === 'conflict').length
}
function batchReturnedCount(b: PatchBatch): number {
  return returnedItems(b.items).length
}

function loadBatches() {
  batches.value = listBatches()
}

// ===== 漏洞记录页：接收补丁依据并按原范围确认 =====
const evidenceList = ref<PatchEvidence[]>([])
const confirmedVulns = ref<Record<number, { at: string; note: string; reviewer: string }>>({})
const evidenceBasisOpen = reactive<Record<string, boolean>>({})
const vulnConfirmNote = reactive<Record<number, string>>({})
const vulnActionMessages = reactive<Record<number, { text: string; ok: boolean }>>({})
const evidenceActionMessages = reactive<Record<string, { text: string; ok: boolean }>>({})

interface EvidenceGroup {
  vulnId: number | null
  cve: string
  packageName: string
  severity: string
  items: PatchEvidence[]
}

const evidenceGroups = computed<EvidenceGroup[]>(() => {
  const groups = new Map<number | 'none', EvidenceGroup>()
  for (const ev of evidenceList.value) {
    const key = ev.vulnId ?? 'none'
    let group = groups.get(key)
    if (!group) {
      group = {
        vulnId: ev.vulnId,
        cve: ev.cve,
        packageName: ev.packageName,
        severity: ev.severity,
        items: [],
      }
      groups.set(key, group)
    }
    group.items.push(ev)
  }
  return [...groups.values()]
})

function loadVulnEvidence() {
  evidenceList.value = allEvidence()
  const confirmed: Record<number, { at: string; note: string; reviewer: string }> = {}
  for (const ev of evidenceList.value) {
    if (ev.vulnId == null) continue
    if (!(ev.vulnId in vulnConfirmNote)) vulnConfirmNote[ev.vulnId] = ''
    const review = vulnReviewFor(ev.vulnId)
    if (review) confirmed[ev.vulnId] = { at: review.confirmedAt, note: review.note, reviewer: review.reviewer }
  }
  confirmedVulns.value = confirmed
}

function toggleEvidenceBasis(evidenceId: string) {
  evidenceBasisOpen[evidenceId] = !evidenceBasisOpen[evidenceId]
}

function onConfirmVuln(vulnId: number | null) {
  if (vulnId === null) {
    return
  }
  const note = vulnConfirmNote[vulnId] ?? ''
  const result = confirmVulnReviews(vulnId, note, '审核者')
  vulnActionMessages[vulnId] = { text: result.message, ok: result.ok }
  loadVulnEvidence()
}

function onConfirmEvidence(evidence: PatchEvidence) {
  const result = confirmEvidenceReview(evidence.id, '', '审核者')
  evidenceActionMessages[evidence.id] = { text: result.message, ok: result.ok }
  loadVulnEvidence()
}

// 跨模块关联数据展示
const crossModuleData = computed(() => {
  const items: { label: string; value: string }[] = []
  try {
    if (meta.key === 'dep') {
      const vulnRows = listRows('vuln')
      const relatedCount = rows.value.filter(r => vulnRows.some(v => String(v['受影响包'] ?? '') === String(r['包名'] ?? ''))).length
      items.push({ label: '关联漏洞包数', value: String(relatedCount) })
      items.push({ label: '漏洞记录总数', value: String(vulnRows.length) })
    }
    if (meta.key === 'vuln') {
      const depRows = listRows('dep')
      items.push({ label: '依赖清单数', value: String(depRows.length) })
    }
    if (meta.key === 'artifact') {
      const signRows = listRows('sign')
      const relatedSigns = rows.value.filter(r => signRows.some(s => String(s['签名对象'] ?? '') === String(r['产物路径'] ?? ''))).length
      items.push({ label: '关联签名验证数', value: String(relatedSigns) })
    }
    if (meta.key === 'sign') {
      const artifactRows = listRows('artifact')
      items.push({ label: '构建产物数', value: String(artifactRows.length) })
    }
    if (meta.key === 'config') {
      const envRows = listRows('env_var')
      items.push({ label: '环境变量数', value: String(envRows.length) })
    }
    if (meta.key === 'license') {
      const depRows = listRows('dep')
      items.push({ label: '依赖清单数', value: String(depRows.length) })
    }
    if (meta.key === 'monitor') {
      const alertCount = rows.value.filter(r => (Number(r['当前值']) || 0) > (Number(r['阈值']) || Infinity)).length
      items.push({ label: '告警项数', value: String(alertCount) })
    }
  } catch { /* ignore */ }
  return items
})

function resetFilters() {
  filters.value = {}
  void reload()
}

async function exportRows() {
  errorMessage.value = ''
  try {
    await downloadEntries(meta.key, filters.value)
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '导出失败'
  }
}

function exportJSON() {
  errorMessage.value = ''
  try { downloadAllJSON() } catch (error) { errorMessage.value = error instanceof Error ? error.message : 'JSON导出失败' }
}

async function batchConfirmAll() {
  errorMessage.value = ''
  try {
    const result = batchConfirm(meta.key)
    errorMessage.value = result.errors.length ? `批量确认：成功${result.processed}条，失败${result.failed}条` : `批量确认完成：处理${result.processed}条`
    await reload()
  } catch (error) { errorMessage.value = error instanceof Error ? error.message : '批量确认失败' }
}

async function batchRollbackAll() {
  errorMessage.value = ''
  try {
    const result = batchRollback(meta.key)
    errorMessage.value = result.errors.length ? `批量撤回：成功${result.processed}条，失败${result.failed}条` : `批量撤回完成：处理${result.processed}条`
    await reload()
  } catch (error) { errorMessage.value = error instanceof Error ? error.message : '批量撤回失败' }
}

function openCreate() {
  createValues.value = Object.fromEntries(meta.fields.map((field) => [field, '']))
  errorMessage.value = ''
  showCreate.value = true
}

async function submitCreate() {
  creating.value = true
  errorMessage.value = ''
  try {
    const result = await createEntry(meta.key, createValues.value)
    if (!result.ok) throw new Error(result.message)
    showCreate.value = false
    await reload()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '登记失败'
  } finally {
    creating.value = false
  }
}

async function runAction(action: string, row: EntryRow) {
  errorMessage.value = ''
  try {
    const result = await applyAction(meta.key, Number(row.id), action)
    if (!result.ok) throw new Error(result.message)
    await reload()
    loadBatches()
    if (isVulnModule.value) loadVulnEvidence()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '操作失败'
  }
}

let requestNumber = 0
async function reload() {
  const current = ++requestNumber
  errorMessage.value = ''
  try {
    const payload = await listEntries(meta.key, filters.value)
    if (current !== requestNumber) return
    rows.value = payload.items
    total.value = payload.total
    if (isVulnModule.value) loadVulnEvidence()
  } catch (error) {
    if (current === requestNumber) errorMessage.value = error instanceof Error ? error.message : '业务列表读取失败'
  }
}

onMounted(() => {
  void reload()
  loadBatches()
  if (isVulnModule.value) loadVulnEvidence()
  unsubscribeBatch = subscribeBatchStore(() => {
    loadBatches()
    if (isVulnModule.value) loadVulnEvidence()
  })
})

onUnmounted(() => {
  if (unsubscribeBatch) unsubscribeBatch()
})
</script>

<style scoped>
.check-col { width: 40px; text-align: center; }
.check-col input { width: 16px; height: 16px; cursor: pointer; accent-color: #175849; }
.batch-entry-btn { white-space: nowrap; }
.modal-hint { font-size: 13px; color: var(--muted); line-height: 1.7; margin: 0 0 12px; }
.batch-candidate-list { list-style: none; margin: 0 0 12px; padding: 0; display: flex; flex-direction: column; gap: 8px; max-height: 46vh; overflow: auto; }
.batch-candidate-list li { display: flex; justify-content: space-between; gap: 12px; align-items: center; border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; background: #fafbfc; flex-wrap: wrap; }
.candidate-meta { display: block; font-size: 12px; color: var(--muted); margin-top: 2px; }
.candidate-scope { font-size: 12px; text-align: right; }
.scope-linked { color: #166534; }
.scope-missing { color: #b54708; }
.batch-list-panel, .vuln-evidence-panel { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; }
.evidence-panel-head { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
.evidence-panel-head h3 { margin: 0; font-size: 16px; }
.panel-sub { font-size: 12px; color: var(--muted); }
.evidence-empty { font-size: 13px; color: var(--muted); line-height: 1.7; margin: 4px 0; }
.batch-cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 10px; }
.batch-card-mini { border: 1px solid var(--border); border-radius: 8px; padding: 12px; background: #fafbfc; display: flex; flex-direction: column; gap: 8px; }
.batch-card-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.batch-card-meta { font-size: 12px; color: var(--muted); line-height: 1.7; }
.btn.small { min-height: 32px; padding: 4px 12px; font-size: 12px; }
.vuln-evidence-group { border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; margin-bottom: 12px; background: #fcfdfc; }
.vuln-group-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; margin-bottom: 10px; }
.evidence-card { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 8px; background: #fff; }
.evidence-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 13px; }
.evidence-meta { font-size: 12px; color: var(--muted); margin: 6px 0; line-height: 1.7; }
.evidence-note { font-size: 12.5px; margin: 4px 0; line-height: 1.7; }
.basis-box { margin-top: 8px; border: 1px dashed var(--border); border-radius: 8px; padding: 10px 12px; background: #f8faf9; }
.basis-box dl { margin: 0; display: grid; grid-template-columns: 130px 1fr; gap: 6px 10px; }
.basis-box dt { font-size: 12px; color: var(--muted); }
.basis-box dd { margin: 0; font-size: 12.5px; line-height: 1.7; }
.basis-ok { color: #166534; }
.basis-bad { color: #b42318; }
.vuln-confirm-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 8px; }
.evidence-card-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-top: 10px; }
.vuln-confirm-input { flex: 1; min-width: 220px; border: 1px solid #9eafa4; border-radius: 6px; padding: 8px; font: inherit; }
.evidence-action-msg { font-size: 12.5px; margin: 8px 0 0; }
.msg-ok { color: #067647; }
@media (max-width: 720px) {
  .basis-box dl { grid-template-columns: 1fr; }
  .candidate-scope { text-align: left; }
}
</style>
