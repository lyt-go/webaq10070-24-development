<template>
  <section class="page batch-page" :data-batch-id="batchId" data-testid="patch-batch-view">
    <header class="page-head batch-head">
      <div>
        <RouterLink class="back-link" data-testid="back-to-patch" to="/patch">← 返回补丁管理</RouterLink>
        <h2>补丁批量复查 <span class="batch-id mono" data-testid="batch-id">{{ batch?.id ?? batchId }}</span></h2>
        <p class="page-desc">
          按确定批次时锁定的原漏洞范围，对实际选中的补丁逐项复核，并把已办理的补丁依据交接给漏洞记录。
        </p>
      </div>
      <div class="page-actions">
        <span class="badge" :class="batch?.status === 'submitted' ? 'badge-green' : 'badge-blue'" data-testid="batch-status">
          {{ batch?.status === 'submitted' ? '已提交一批结果' : '复查进行中' }}
        </span>
        <RouterLink class="btn primary" data-testid="goto-vuln" to="/vuln">前往漏洞记录接收依据 →</RouterLink>
      </div>
    </header>

    <div v-if="!batch" class="modal-backdrop-inline" data-testid="batch-not-found">
      <div class="panel">
        <p>没有找到批次 {{ batchId }}，它可能已被清除。</p>
        <RouterLink class="btn primary" to="/patch">回到补丁管理重新选择</RouterLink>
      </div>
    </div>

    <template v-else>
      <div v-if="batch.reapplyNotice" class="notice notice-info" data-testid="reapply-notice">
        <strong>退回项再申请：</strong>{{ batch.reapplyNotice }}
      </div>
      <div v-if="actionMessage" class="notice" :class="messageOk ? 'notice-ok' : 'notice-warn'" data-testid="batch-action-message">
        {{ actionMessage }}
      </div>

      <!-- 批量核对资源：确定批次后才动态取得 -->
      <section class="panel resource-panel" data-testid="batch-resource-panel">
        <div class="resource-head">
          <h3>批量核对资源</h3>
          <span v-if="resource" class="badge badge-green" data-testid="batch-resource-loaded">
            资源已取得 · {{ resource.resourceId }} · <span data-testid="batch-resource-version">{{ resource.version }}</span>
          </span>
          <span v-else-if="resourceError" class="badge badge-red" data-testid="batch-resource-error">{{ resourceError }}</span>
          <span v-else class="badge badge-yellow loading-indicator" data-testid="batch-resource-loading">正在取得批量核对资源…</span>
        </div>
        <p class="resource-purpose" v-if="resource">{{ resource.purpose }}</p>
        <ol class="checklist resource-checklist" v-if="resource">
          <li v-for="(rule, index) in resource.checklist" :key="rule.id" class="checklist-item" :data-testid="`batch-check-item-${index + 1}`">
            <span class="check-icon passed-icon"></span>
            <div>
              <strong>{{ rule.title }}</strong>
              <p>{{ rule.detail }}</p>
            </div>
          </li>
        </ol>
        <p class="resource-policy" v-if="resource">
          <strong>冲突口径：</strong>{{ resource.conflictPolicy }}<br />
          <strong>去重口径：</strong>{{ resource.dedupPolicy }}
        </p>
      </section>

      <!-- 原漏洞范围 -->
      <section class="panel scope-panel" data-testid="batch-scope-panel">
        <h3>本批原漏洞范围（{{ scopeRows.length }}）</h3>
        <div class="scope-chips">
          <span
            v-for="item in batch.items"
            :key="`scope-${item.uid}`"
            class="scope-chip"
            :data-testid="`batch-scope-${item.vulnId ?? 'none'}-${item.patchId}`"
          >
            <span class="mono">{{ item.cve || 'CVE未关联' }}</span>
            <em>{{ item.packageName || '未匹配包' }}</em>
            <span class="severity-tag" :data-severity="item.severity">{{ item.severity || '—' }}</span>
            <span class="mono">← {{ item.patchNo }}</span>
          </span>
        </div>
      </section>

      <!-- 办理人 / 整批动作 -->
      <section class="panel batch-action-bar" data-testid="batch-action-bar">
        <label class="reviewer-field">
          <span>接手办理人</span>
          <input v-model="reviewerName" data-testid="batch-reviewer" placeholder="接手人" />
        </label>
        <div class="page-actions">
          <button class="btn primary" type="button" data-testid="submit-batch-results" :disabled="submitting" @click="onSubmitAll">
            {{ submitting ? '提交中…' : '提交一批结果' }}
          </button>
          <button
            class="btn"
            type="button"
            data-testid="reapply-returned"
            :disabled="viewModel.returnedList.length === 0 || reapplying"
            @click="onReapply"
          >
            {{ reapplying ? '生成中…' : `再申请退回项（${viewModel.returnedList.length}）` }}
          </button>
        </div>
      </section>

      <!-- 逐项复核 -->
      <section class="items-panel">
        <h3>候选补丁逐项复查（{{ batch.items.length }} 条）</h3>
        <article
          v-for="item in batch.items"
          :key="item.uid"
          class="batch-item card"
          :data-testid="`batch-item-${item.patchId}`"
          :data-handover="item.handover"
          :data-withdrawn="String(isWithdrawnLive(item))"
        >
          <header class="item-head">
            <div class="item-title">
              <strong class="mono item-patch-no">{{ item.patchNo }}</strong>
              <span class="item-meta">目标版本 {{ item.targetVersion }} · 应用时刻 {{ item.appliedAt }} · 经手 {{ item.patchEditor }}</span>
            </div>
            <div class="item-badges">
              <span class="badge" :class="isWithdrawnLive(item) ? 'badge-red' : 'badge-green'" data-testid="item-patch-status" :data-status="liveStatus(item)">
                补丁当前状态：{{ liveStatus(item) }}
              </span>
              <span class="badge" :class="eligibleLive(item) ? 'badge-blue' : 'badge-red'" data-testid="item-eligibility">
                {{ eligibleLive(item) ? '具备复核资格' : '撤回后无复核资格' }}
              </span>
            </div>
          </header>

          <div class="item-scope">
            对应原漏洞：<strong class="mono">{{ item.cve || '未关联CVE' }}</strong>
            ｜受影响包：{{ item.packageName || '—' }}
            ｜严重等级：{{ item.severity || '—' }}
            ｜范围说明：{{ item.scopeLabel }}
          </div>

          <div class="basis-row">
            <button
              class="link"
              type="button"
              :aria-expanded="basisOpen[item.patchId] === true"
              :data-testid="`item-basis-toggle-${item.patchId}`"
              @click="toggleBasis(item.patchId)"
            >
              {{ basisOpen[item.patchId] ? '收起办理资格依据' : '核对它保留本次办理资格的依据' }}
            </button>
            <div v-if="basisOpen[item.patchId]" class="basis-box" :data-testid="`item-basis-${item.patchId}`">
              <dl>
                <div><dt>入批快照（确定批次时）</dt><dd>{{ item.finalizedBasis.patchStatus }} ｜ {{ item.finalizedBasis.reason }}（取证 {{ item.finalizedBasis.capturedAt }}）</dd></div>
                <div v-if="item.reviewBasis"><dt>复核生成时依据</dt><dd>{{ item.reviewBasis.patchStatus }} ｜ {{ item.reviewBasis.reason }}（取证 {{ item.reviewBasis.capturedAt }}）</dd></div>
              </dl>
            </div>
          </div>

          <div class="review-form">
            <label class="review-field">
              <span>复核结论</span>
              <select v-model="drafts[item.patchId].conclusion" :data-testid="`result-conclusion-${item.patchId}`">
                <option value="核对通过">核对通过</option>
                <option value="退回补正">退回补正</option>
              </select>
            </label>
            <label class="review-field grow">
              <span>复核说明</span>
              <input v-model="drafts[item.patchId].note" :data-testid="`result-note-${item.patchId}`" placeholder="按原漏洞范围填写核对情况" />
            </label>
            <button
              class="btn primary"
              type="button"
              :data-testid="`generate-result-${item.patchId}`"
              :disabled="item.handover === 'delivered'"
              @click="onGenerate(item)"
            >
              生成复核结果
            </button>
            <button
              class="btn ghost"
              type="button"
              :data-testid="`withdraw-patch-${item.patchId}`"
              :disabled="isWithdrawnLive(item)"
              @click="onWithdraw(item)"
            >
              {{ isWithdrawnLive(item) ? '该补丁已撤回' : '撤回该补丁' }}
            </button>
          </div>

          <!-- 结果与交接状态 -->
          <div class="result-line">
            <span v-if="item.resultId" class="badge badge-blue" data-testid="result-state" :data-result-id="item.resultId">
              复核结果已生成：<span class="mono">{{ item.resultId }}</span>（{{ item.conclusion || '核对通过' }} · {{ item.reviewedAt }}）
            </span>
            <span v-else class="badge badge-gray" data-testid="result-state">尚未生成复核结果</span>

            <span v-if="item.handover === 'in_flight'" class="badge badge-yellow handover-badge" data-testid="handover-state">
              交接中：复核结果正在交给漏洞记录…
            </span>
            <button
              v-if="item.handover === 'in_flight'"
              class="btn small"
              type="button"
              :data-testid="`settle-handover-${item.patchId}`"
              @click="onSettle(item)"
            >
              完成交接并核对冲突
            </button>

            <span v-else-if="item.handover === 'delivered'" class="badge badge-green" data-testid="handover-delivered">
              已成功交给漏洞记录 · 回执 <span class="mono">{{ item.receipt }}</span> · {{ item.handoverAt }}
            </span>

            <span v-else-if="item.handover === 'conflict'" class="badge badge-red" data-testid="handover-conflict">
              交接冲突：撤回与交接发生冲突，未送达
            </span>
            <p v-if="item.conflictReason" class="conflict-reason" data-testid="conflict-reason">{{ item.conflictReason }}</p>

            <span v-if="item.returnReason" class="badge badge-yellow" data-testid="return-reason">{{ item.returnReason }}</span>
          </div>
        </article>
      </section>

      <!-- 批次结果：撤回范围 / 真实已办结果 / 退回项 分别显示 -->
      <section class="result-summary" data-testid="batch-result-summary">
        <div class="summary-col" data-testid="summary-withdrawal">
          <h4>撤回范围（{{ viewModel.withdrawalList.length }}）</h4>
          <p class="summary-hint">批次期间被原窗口撤回、当前状态为「已撤回」的补丁。</p>
          <ul>
            <li v-for="item in viewModel.withdrawalList" :key="`w-${item.uid}`" :data-testid="`withdrawal-item-${item.patchId}`">
              <strong class="mono">{{ item.patchNo }}</strong>
              <span>{{ liveStatus(item) }}<template v-if="item.withdrawnAt"> · 撤回时刻 {{ item.withdrawnAt }}</template></span>
              <span v-if="item.withdrawnAfterDelivery" class="badge badge-yellow">送达后撤回，依据保留</span>
            </li>
            <li v-if="!viewModel.withdrawalList.length" class="empty-line">本批次没有撤回项</li>
          </ul>
        </div>

        <div class="summary-col" data-testid="summary-done">
          <h4>真实已办结果（{{ viewModel.doneList.length }}）</h4>
          <p class="summary-hint">撤回发生前已真实生成的复核结果，以及实际送达情况。</p>
          <ul>
            <li v-for="item in viewModel.doneList" :key="`d-${item.uid}`" :data-testid="`done-item-${item.patchId}`">
              <strong class="mono">{{ item.patchNo }}</strong>
              <span class="mono result-id">{{ item.resultId }}</span>
              <span class="badge" :class="item.handover === 'delivered' ? 'badge-green' : item.handover === 'conflict' ? 'badge-red' : 'badge-yellow'">
                {{ item.handover === 'delivered' ? `已交接 ${item.receipt}` : item.handover === 'conflict' ? '已生成但交接冲突' : '交接途中' }}
              </span>
            </li>
            <li v-if="!viewModel.doneList.length" class="empty-line">暂无已生成的复核结果</li>
          </ul>
        </div>

        <div class="summary-col" data-testid="summary-returned">
          <h4>退回项（{{ viewModel.returnedList.length }}）</h4>
          <p class="summary-hint">须退回办理、可通过「再申请退回项」生成新批次的补丁；已成功交接的笔次不在其中。</p>
          <ul>
            <li v-for="item in viewModel.returnedList" :key="`r-${item.uid}`" :data-testid="`returned-item-${item.patchId}`">
              <strong class="mono">{{ item.patchNo }}</strong>
              <span>{{ item.handover === 'conflict' ? '交接与撤回冲突' : item.returnReason || '复核退回补正' }}</span>
            </li>
            <li v-if="!viewModel.returnedList.length" class="empty-line">没有退回项</li>
          </ul>
        </div>
      </section>

      <footer class="page-foot">
        <span>批次数据保存在本机浏览器；漏洞记录页可接收上述已交接依据</span>
        <RouterLink class="link" data-testid="footer-goto-vuln" to="/vuln">到漏洞记录列表页继续检查确认 →</RouterLink>
      </footer>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { subscribeBatchStore } from '@/data/batch-store'
import { refreshEntryCache, listRows } from '@/data/local-store'
import type { BatchItem, PatchBatch, ReviewConclusion } from '@/data/batch-types'
import type { BatchCheckResource } from '@/domain/patch-batch-resource'
import {
  generateItemResult,
  getBatch,
  loadBatchCheckResource,
  reapplyReturned,
  resumeInFlightHandovers,
  settleHandover,
  submitBatchResults,
} from '@/api/patch-batch-service'
import { runAction } from '@/api/local-service'
import { returnedItems, withdrawalItems, completedResultItems } from '@/domain/patch-batch'

const route = useRoute()
const router = useRouter()
const batchId = String(route.params.batchId ?? '')

const storeTick = ref(0)
const rowsTick = ref(0)
// 单一视图模型：tick 变化时一次性重算批次、补丁当前状态与三组结果列表。
// 列表直接作为该 computed 返回对象的属性供模板读取，避免跨 computed 链
// 缓存原始可变对象导致的不刷新。
const viewModel = computed(() => {
  void storeTick.value
  void rowsTick.value
  const current = getBatch(batchId)
  const patchRowsNow = listRows('patch')
  return {
    batch: current,
    patchRows: patchRowsNow,
    withdrawalList: current ? withdrawalItems(current.items, patchRowsNow) : ([] as BatchItem[]),
    doneList: current ? completedResultItems(current.items) : ([] as BatchItem[]),
    returnedList: current ? returnedItems(current.items) : ([] as BatchItem[]),
  }
})
const batch = computed<PatchBatch | undefined>(() => viewModel.value.batch)
const patchRows = computed(() => viewModel.value.patchRows)

const resource = ref<BatchCheckResource | null>(null)
const resourceError = ref('')
const actionMessage = ref('')
const messageOk = ref(true)
const submitting = ref(false)
const reapplying = ref(false)
const basisOpen = reactive<Record<number, boolean>>({})
const drafts = reactive<Record<number, { conclusion: ReviewConclusion; note: string }>>({})

// 首屏渲染前就为批次条目准备表单草稿，避免模板访问 undefined.conclusion
const initialBatch = getBatch(batchId)
const reviewerName = ref(initialBatch?.reviewer || '接手人')
for (const item of initialBatch?.items ?? []) {
  drafts[item.patchId] = {
    conclusion: (item.conclusion || '核对通过') as ReviewConclusion,
    note: item.reviewNote ?? '',
  }
}

let unsubscribe: (() => void) | null = null
let storageHandler: ((event: StorageEvent) => void) | null = null

function syncDrafts(current: PatchBatch | undefined) {
  if (!current) return
  if (!reviewerName.value) reviewerName.value = current.reviewer || '接手人'
  for (const item of current.items) {
    if (!drafts[item.patchId]) {
      drafts[item.patchId] = {
        conclusion: (item.conclusion || '核对通过') as ReviewConclusion,
        note: item.reviewNote ?? '',
      }
    }
  }
}

function showMessage(text: string, ok = true) {
  actionMessage.value = text
  messageOk.value = ok
}

function livePatch(item: BatchItem) {
  return patchRows.value.find((row) => Number(row.id) === item.patchId)
}
function liveStatus(item: BatchItem): string {
  return String(livePatch(item)?.status ?? item.finalizedBasis.patchStatus ?? '记录缺失')
}
function isWithdrawnLive(item: BatchItem): boolean {
  return liveStatus(item) === '已撤回' || item.withdrawn
}
function eligibleLive(item: BatchItem): boolean {
  return !isWithdrawnLive(item)
}
function toggleBasis(patchId: number) {
  basisOpen[patchId] = !basisOpen[patchId]
}

const scopeRows = computed(() => batch.value?.items ?? [])

async function onGenerate(item: BatchItem) {
  const draft = drafts[item.patchId] ?? { conclusion: '核对通过' as ReviewConclusion, note: '' }
  const result = generateItemResult(batchId, item.patchId, {
    conclusion: draft.conclusion,
    note: draft.note,
    reviewer: reviewerName.value,
  })
  showMessage(result.message, result.ok)
  storeTick.value += 1
}

function onSettle(item: BatchItem) {
  const result = settleHandover(batchId, item.patchId)
  showMessage(result.message, result.ok)
  storeTick.value += 1
}

async function onWithdraw(item: BatchItem) {
  const result = await runAction('patch', item.patchId, '撤回记录')
  if (!result.ok) {
    showMessage(result.message, false)
    return
  }
  refreshEntryCache()
  rowsTick.value += 1
  // 撤回钩子已同步调和在途交接；再强制刷新一次批次视图
  storeTick.value += 1
  showMessage(`补丁 ${item.patchNo} 已撤回：${result.message}。若该条目正在交接，已按冲突口径处理。`, true)
}

async function onSubmitAll() {
  submitting.value = true
  try {
    const result = submitBatchResults(batchId, { reviewer: reviewerName.value })
    showMessage(result.message, result.ok)
    storeTick.value += 1
  } finally {
    submitting.value = false
  }
}

async function onReapply() {
  reapplying.value = true
  try {
    const result = reapplyReturned(batchId)
    showMessage(result.message, result.ok)
    storeTick.value += 1
    if (result.ok && result.batch) {
      await router.push({ name: 'patch-batch', params: { batchId: result.batch.id } })
    }
  } finally {
    reapplying.value = false
  }
}

onMounted(() => {
  unsubscribe = subscribeBatchStore(() => {
    storeTick.value += 1
    syncDrafts(getBatch(batchId))
  })
  syncDrafts(getBatch(batchId))
  resumeInFlightHandovers(batchId)
  loadBatchCheckResource()
    .then((resourceData) => {
      resource.value = resourceData
    })
    .catch((error: unknown) => {
      resourceError.value = error instanceof Error ? error.message : '批量核对资源加载失败'
    })
  // 其它窗口改动主数据（如在补丁列表撤回）时刷新补丁当前状态
  storageHandler = (event: StorageEvent) => {
    if (event.key === 'build-trace-desk:entries') {
      refreshEntryCache()
      rowsTick.value += 1
    }
  }
  window.addEventListener('storage', storageHandler)
})

onUnmounted(() => {
  if (unsubscribe) unsubscribe()
  if (storageHandler) window.removeEventListener('storage', storageHandler)
})
</script>

<style scoped>
.batch-head { align-items: flex-start; }
.back-link { display: inline-block; margin-bottom: 8px; font-size: 13px; }
.batch-id { font-size: 0.62em; color: var(--muted); font-weight: 600; letter-spacing: 0; }
.panel { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }
.panel h3, .panel h4 { margin: 0 0 10px; }
.notice { border-radius: 8px; padding: 10px 14px; margin-bottom: 12px; font-size: 13px; border: 1px solid var(--border); background: #fff; }
.notice-ok { background: #ecfdf3; border-color: #a6f4c5; color: #067647; }
.notice-warn { background: #fffaeb; border-color: #fedf89; color: #b54708; }
.notice-info { background: #eff8ff; border-color: #b2ddff; color: #175cd3; }
.resource-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.resource-purpose { color: var(--muted); font-size: 13px; margin: 8px 0; }
.resource-checklist { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 8px; margin: 0; padding: 0; list-style: none; }
.resource-checklist .checklist-item { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; align-items: flex-start; }
.resource-checklist .check-icon { margin-top: 3px; flex: 0 0 auto; }
.resource-checklist p { margin: 4px 0 0; font-size: 12px; color: var(--muted); line-height: 1.6; }
.resource-policy { font-size: 12px; color: var(--muted); line-height: 1.8; margin: 10px 0 0; }
.scope-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.scope-chip { display: inline-flex; align-items: center; gap: 8px; background: #f4f7f5; border: 1px solid var(--border); border-radius: 999px; padding: 5px 12px; font-size: 12px; }
.scope-chip em { font-style: normal; color: var(--muted); }
.severity-tag { border-radius: 999px; padding: 1px 8px; font-weight: 600; background: #e6ede7; color: #344e40; }
.batch-action-bar { display: flex; align-items: flex-end; justify-content: space-between; gap: 14px; flex-wrap: wrap; }
.reviewer-field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
.reviewer-field input { min-width: 180px; border: 1px solid #9eafa4; border-radius: 6px; padding: 8px; font: inherit; }
.items-panel h3 { margin: 18px 0 10px; }
.batch-item.card { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; }
.batch-item[data-handover="conflict"] { border-left: 4px solid #dc2626; }
.batch-item[data-handover="delivered"] { border-left: 4px solid #16a34a; }
.item-head { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.item-title { display: flex; flex-direction: column; gap: 4px; }
.item-patch-no { font-size: 15px; }
.item-meta { font-size: 12px; color: var(--muted); }
.item-badges { display: flex; gap: 6px; flex-wrap: wrap; }
.item-scope { font-size: 12.5px; margin: 10px 0; padding: 8px 10px; background: #f8faf9; border-radius: 6px; line-height: 1.7; }
.basis-row { margin: 6px 0 10px; }
.basis-box { margin-top: 8px; border: 1px dashed var(--border); border-radius: 8px; padding: 10px 12px; background: #fafbfc; }
.basis-box dl { margin: 0; }
.basis-box dl > div { margin-bottom: 8px; }
.basis-box dt { font-size: 12px; color: var(--muted); margin-bottom: 2px; }
.basis-box dd { margin: 0; font-size: 12.5px; line-height: 1.7; }
.review-form { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
.review-field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
.review-field.grow { flex: 1; min-width: 220px; }
.review-field select, .review-field input { border: 1px solid #9eafa4; border-radius: 6px; padding: 8px; font: inherit; min-height: 40px; }
.btn.small { min-height: 32px; padding: 4px 10px; font-size: 12px; }
.result-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
.handover-badge { animation: pulse 1.4s ease-in-out infinite; }
.conflict-reason { flex-basis: 100%; margin: 4px 0 0; color: #b42318; font-size: 12.5px; line-height: 1.7; }
.result-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin: 18px 0; }
.summary-col { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.summary-col h4 { margin: 0 0 6px; font-size: 14px; }
.summary-hint { font-size: 12px; color: var(--muted); margin: 0 0 10px; line-height: 1.6; }
.summary-col ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.summary-col li { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px; border-bottom: 1px solid #f0f2f5; padding-bottom: 8px; }
.summary-col li:last-child { border-bottom: none; }
.summary-col .result-id { color: var(--muted); font-size: 11px; }
.empty-line { color: var(--muted); justify-content: flex-start; }
.modal-backdrop-inline { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 40px; text-align: center; }
@media (max-width: 720px) {
  .review-form .btn { width: 100%; }
}
</style>
