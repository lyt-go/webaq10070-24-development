/**
 * 补丁批量复查应用服务：批次创建、逐项复核、交接状态机、
 * 撤回冲突调和、整批提交、退回项再申请去重，以及漏洞记录侧确认。
 *
 * 所有写入都经过 batch-store 落盘并通知订阅视图；
 * 补丁/漏洞主数据通过 local-store 读取最新状态。
 */
import { listRows } from '@/data/local-store'
import type { EntryRow } from '@/data/types'
import type {
  BatchItem,
  BatchOutcome,
  PatchBatch,
  PatchEvidence,
  ReviewConclusion,
} from '@/data/batch-types'
import {
  assessQualification,
  evidenceDedupKey,
  linkPatchToVuln,
  makeBatchId,
  makeSeqId,
  nowText,
  returnedItems,
} from '@/domain/patch-batch'
import type { BatchCheckResource } from '@/domain/patch-batch-resource'
import {
  commitBatchStore,
  getBatchState,
} from '@/data/batch-store'
import { registerActionHook } from './action-hooks'

// ===== 批量核对资源：仅在确定批次后由调用方触发动态加载 =====
let resourcePromise: Promise<BatchCheckResource> | null = null
let loadedResourceVersion = 'patch-batch-check/v1.0.0'

export function loadBatchCheckResource(): Promise<BatchCheckResource> {
  if (!resourcePromise) {
    resourcePromise = import('../domain/patch-batch-resource').then((mod) => {
      loadedResourceVersion = mod.BATCH_CHECK_RESOURCE.version
      return mod.BATCH_CHECK_RESOURCE
    })
  }
  return resourcePromise
}

// ===== 读取 =====
export function listBatches(): PatchBatch[] {
  return [...getBatchState().batches].sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
}

export function getBatch(batchId: string): PatchBatch | undefined {
  return getBatchState().batches.find((b) => b.id === batchId)
}

export function listEvidenceForVuln(vulnId: number): PatchEvidence[] {
  return getBatchState()
    .evidence.filter((e) => e.vulnId === vulnId)
    .sort((a, b) => (a.deliveredAt < b.deliveredAt ? 1 : -1))
}

export function allEvidence(): PatchEvidence[] {
  return [...getBatchState().evidence]
}

export function vulnReviewFor(vulnId: number) {
  return getBatchState().vulnReviews.find((r) => r.vulnId === vulnId) ?? null
}

function compactDay(): string {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}`
}

function nextSeq(prefix: 'PR' | 'HR' | 'EVID'): string {
  const state = getBatchState()
  state.seq += 1
  return makeSeqId(prefix, state.seq)
}

function findItem(batch: PatchBatch, patchId: number): BatchItem | undefined {
  return batch.items.find((item) => item.patchId === patchId)
}

function livePatch(patchId: number): EntryRow | undefined {
  return listRows('patch').find((row) => Number(row.id) === patchId)
}

// ===== 创建批次（「确定批次」） =====
export interface CreateBatchResult extends BatchOutcome {
  batch?: PatchBatch
}

export function createBatchFromSelection(patchIds: number[], reviewer = '接手人'): CreateBatchResult {
  const ids = [...new Set(patchIds.map((id) => Number(id)))]
  if (ids.length === 0) {
    return { ok: false, message: '请先勾选实际要复查的补丁' }
  }
  const patchRows = listRows('patch')
  const vulnRows = listRows('vuln')
  const chosen = ids
    .map((id) => patchRows.find((row) => Number(row.id) === id))
    .filter((row): row is EntryRow => Boolean(row))
  if (chosen.length === 0) {
    return { ok: false, message: '选中的补丁记录不存在或已被清除' }
  }

  const state = getBatchState()
  const id = makeBatchId(state.batches.filter((b) => b.id.startsWith(`BATCH-${compactDay()}`)).length)
  const now = nowText()

  const items: BatchItem[] = chosen.map((patch) => {
    const link = linkPatchToVuln(patch, vulnRows)
    const basis = assessQualification(patch, 'finalize', now)
    return {
      uid: `${id}:${Number(patch.id)}`,
      patchId: Number(patch.id),
      patchNo: String(patch['补丁编号'] ?? ''),
      targetVersion: String(patch['目标版本'] ?? ''),
      appliedAt: String(patch['应用时刻'] ?? ''),
      patchEditor: String(patch['经手编辑'] ?? ''),
      vulnId: link.vuln ? Number(link.vuln.id) : null,
      cve: link.cve,
      packageName: link.packageName,
      severity: link.severity,
      scopeLabel: link.scopeLabel,
      finalizedBasis: basis,
      conclusion: '',
      reviewNote: '',
      reviewer,
      resultId: null,
      reviewedAt: null,
      reviewBasis: null,
      returnReason: null,
      handover: 'none',
      handoverStartedAt: null,
      handoverAt: null,
      receipt: null,
      conflictReason: null,
      withdrawn: basis.patchStatus === '已撤回',
      withdrawnAt: basis.patchStatus === '已撤回' ? now : null,
      withdrawnAfterDelivery: false,
      originBatchId: null,
      reappliedFromUid: null,
    }
  })

  const batch: PatchBatch = {
    id,
    createdAt: now,
    finalizedAt: now,
    status: 'active',
    reviewer,
    items,
    reapplyOf: null,
    submittedAt: null,
    submitSummary: null,
  }
  state.batches.push(batch)
  commitBatchStore()
  return {
    ok: true,
    message: `批次 ${id} 已确定，锁定 ${items.length} 条实际选中补丁的原漏洞范围`,
    batch,
  }
}

// ===== 交接提交（冲突判定 + 写入漏洞依据） =====
function commitHandover(batch: PatchBatch, item: BatchItem): BatchOutcome {
  const patch = livePatch(item.patchId)
  const basis = assessQualification(patch, 'handover')
  const at = nowText()

  // 冲突口径：交接提交瞬间补丁已撤回（或记录缺失）→ 不送达，判冲突/退回
  if (!basis.qualified) {
    item.handover = 'conflict'
    item.handoverAt = at
    item.conflictReason =
      `交接提交时补丁 ${item.patchNo} 状态为「${basis.patchStatus}」，` +
      `撤回范围与交接发生冲突；复核结果作为撤回前真实已办保留，本次依据不写入漏洞记录。`
    if (!item.withdrawn) {
      item.withdrawn = true
      item.withdrawnAt = at
    }
    commitBatchStore()
    return { ok: false, message: item.conflictReason, outcome: 'conflict' }
  }

  // 正常送达：写一条漏洞记录可接收的补丁依据（按 补丁+漏洞 去重）
  item.handover = 'delivered'
  item.handoverAt = at
  item.receipt = nextSeq('HR')
  if (!item.reviewedAt) item.reviewedAt = at
  if (!item.resultId) item.resultId = nextSeq('PR')

  const state = getBatchState()
  const evidence: PatchEvidence = {
    id: nextSeq('EVID'),
    dedupKey: evidenceDedupKey(item.patchId, item.vulnId),
    batchId: batch.id,
    itemUid: item.uid,
    resultId: item.resultId,
    receipt: item.receipt,
    resourceVersion: loadedResourceVersion,
    patchId: item.patchId,
    patchNo: item.patchNo,
    targetVersion: item.targetVersion,
    vulnId: item.vulnId,
    cve: item.cve,
    packageName: item.packageName,
    severity: item.severity,
    conclusion: (item.conclusion || '核对通过') as ReviewConclusion,
    note: item.reviewNote,
    reviewer: item.reviewer || batch.reviewer || '审核者',
    reviewedAt: item.reviewedAt ?? at,
    deliveredAt: at,
    basis,
    scope: [
      {
        vulnId: item.vulnId,
        cve: item.cve,
        packageName: item.packageName,
        severity: item.severity,
      },
    ],
    vulnConfirmState: '待核对',
    vulnConfirmedAt: null,
    vulnConfirmNote: '',
    postDeliveryWithdrawnAt: null,
  }

  // 幂等保护：同一 itemUid 已有依据则不重复写
  if (!state.evidence.some((e) => e.itemUid === item.uid)) {
    state.evidence.push(evidence)
  }
  commitBatchStore()
  return {
    ok: true,
    message: `补丁 ${item.patchNo} 的复核依据已交接至漏洞记录（回执 ${item.receipt}）`,
    outcome: 'delivered',
  }
}

const autoSettleTimers = new Map<string, ReturnType<typeof setTimeout>>()

function scheduleAutoSettle(batchId: string, patchId: number, delayMs = 2500): void {
  if (typeof window === 'undefined') return
  const batch = getBatch(batchId)
  const item = batch && findItem(batch, patchId)
  if (!item || item.handover !== 'in_flight') return
  const key = item.uid
  const existing = autoSettleTimers.get(key)
  if (existing) clearTimeout(existing)
  const timer = setTimeout(() => {
    autoSettleTimers.delete(key)
    settleHandover(batchId, patchId)
  }, delayMs)
  autoSettleTimers.set(key, timer)
}

/** 视图挂载时，把仍停留在「交接中」的条目安排一次自动落定（保留短暂途中态） */
export function resumeInFlightHandovers(batchId: string): void {
  const batch = getBatch(batchId)
  if (!batch) return
  for (const item of batch.items) {
    if (item.handover === 'in_flight') scheduleAutoSettle(batchId, item.patchId, 1200)
  }
}

/** 手动完成交接（测试/审核者可在「交接中」显式落定） */
export function settleHandover(batchId: string, patchId: number): BatchOutcome {
  const batch = getBatch(batchId)
  if (!batch) return { ok: false, message: '批次不存在', outcome: 'none' }
  const item = findItem(batch, patchId)
  if (!item) return { ok: false, message: '批次中没有该补丁', outcome: 'none' }
  if (item.handover !== 'in_flight') {
    return {
      ok: item.handover === 'delivered',
      message:
        item.handover === 'delivered'
          ? `补丁 ${item.patchNo} 已完成交接（回执 ${item.receipt ?? ''}）`
          : item.handover === 'conflict'
            ? item.conflictReason ?? '交接已判定冲突'
            : '该条目尚未进入交接途中',
      outcome: item.handover === 'delivered' ? 'delivered' : item.handover === 'conflict' ? 'conflict' : 'none',
    }
  }
  const timer = autoSettleTimers.get(item.uid)
  if (timer) {
    clearTimeout(timer)
    autoSettleTimers.delete(item.uid)
  }
  return commitHandover(batch, item)
}

export interface GenerateResultInput {
  conclusion?: ReviewConclusion | ''
  note?: string
  reviewer?: string
}

/** 生成单条复核结果；「核对通过」随即进入交接途中 */
export function generateItemResult(
  batchId: string,
  patchId: number,
  input: GenerateResultInput = {},
): BatchOutcome {
  const batch = getBatch(batchId)
  if (!batch) return { ok: false, message: '批次不存在' }
  const item = findItem(batch, patchId)
  if (!item) return { ok: false, message: '批次中没有该补丁' }
  if (item.handover === 'delivered') {
    return { ok: false, message: `补丁 ${item.patchNo} 已成功交接，不能重复生成结果` }
  }

  const conclusion: ReviewConclusion = input.conclusion || item.conclusion || '核对通过'
  const note = (input.note ?? item.reviewNote ?? '').trim()
  const reviewer = (input.reviewer ?? item.reviewer ?? batch.reviewer ?? '审核者').trim()
  const now = nowText()
  const basis = assessQualification(livePatch(patchId), 'review', now)

  item.conclusion = conclusion
  item.reviewNote = note
  item.reviewer = reviewer
  item.reviewedAt = now
  item.reviewBasis = basis
  if (!item.resultId) item.resultId = nextSeq('PR')

  if (conclusion === '退回补正') {
    item.handover = 'none'
    item.handoverStartedAt = null
    item.returnReason = note || '复核结论为退回补正，需退回办理'
    item.conflictReason = null
    commitBatchStore()
    return { ok: true, message: `补丁 ${item.patchNo} 复核结果 ${item.resultId} 已生成，结论：退回补正` }
  }

  item.returnReason = null
  item.conflictReason = null
  item.handover = 'in_flight'
  item.handoverStartedAt = now
  commitBatchStore()
  scheduleAutoSettle(batchId, patchId)
  return {
    ok: true,
    message: `补丁 ${item.patchNo} 复核结果 ${item.resultId} 已生成，正在交接到漏洞记录…`,
    outcome: 'none',
  }
}

export interface SubmitBatchResultSummary {
  ok: boolean
  message: string
  total: number
  delivered: number
  conflict: number
  returned: number
  skippedDelivered: number
}

/** 接手人一次性提交整批结果：未办条目自动生成结果并逐条交接，冲突按口径落定 */
export function submitBatchResults(
  batchId: string,
  input: GenerateResultInput = {},
): SubmitBatchResultSummary {
  const batch = getBatch(batchId)
  if (!batch) {
    return { ok: false, message: '批次不存在', total: 0, delivered: 0, conflict: 0, returned: 0, skippedDelivered: 0 }
  }
  const reviewer = (input.reviewer ?? batch.reviewer ?? '接手人').trim()
  const batchNote = (input.note ?? '').trim()
  let delivered = 0
  let conflict = 0
  let returned = 0
  let skippedDelivered = 0

  for (const item of batch.items) {
    if (item.handover === 'delivered') {
      skippedDelivered += 1
      continue
    }
    if (!item.resultId) {
      generateItemResult(batchId, item.patchId, {
        conclusion: (input.conclusion as ReviewConclusion) || '核对通过',
        note: item.reviewNote || batchNote,
        reviewer,
      })
    } else if (item.conclusion === '' || !item.conclusion) {
      item.conclusion = '核对通过'
    }

    const current = getBatch(batchId)?.items.find((i) => i.uid === item.uid)
    if (!current) continue

    if (current.conclusion === '退回补正') {
      returned += 1
      continue
    }
    if (current.handover === 'in_flight') {
      const outcome = settleHandover(batchId, current.patchId)
      if (outcome.outcome === 'delivered') delivered += 1
      else if (outcome.outcome === 'conflict') conflict += 1
    } else if (current.handover === 'conflict') {
      conflict += 1
    }
  }

  const latest = getBatch(batchId)
  if (latest) {
    latest.status = 'submitted'
    latest.submittedAt = nowText()
    latest.reviewer = reviewer
    const progress = {
      delivered: latest.items.filter((i) => i.handover === 'delivered').length,
      conflict: latest.items.filter((i) => i.handover === 'conflict').length,
      returned: returnedItems(latest.items).length,
    }
    latest.submitSummary = `提交 ${latest.items.length} 条：成功交接 ${progress.delivered} 笔，交接冲突 ${progress.conflict} 笔，退回 ${progress.returned} 笔`
    commitBatchStore()
  }

  const summary = getBatch(batchId)?.submitSummary ?? '批次结果已提交'
  return {
    ok: true,
    message: summary,
    total: batch.items.length,
    delivered,
    conflict,
    returned,
    skippedDelivered,
  }
}

// ===== 撤回钩子：补丁撤回与在途交接的冲突调和 =====
export function reconcilePatchWithdrawal(patchId: number): void {
  const state = getBatchState()
  let changed = false
  const at = nowText()

  for (const batch of state.batches) {
    for (const item of batch.items) {
      if (item.patchId !== patchId) continue
      if (!item.withdrawn) {
        item.withdrawn = true
        item.withdrawnAt = at
        changed = true
      }
      if (item.handover === 'in_flight') {
        // 撤回发生在交接途中：立即按冲突落定，不再等待定时器
        const timer = autoSettleTimers.get(item.uid)
        if (timer) {
          clearTimeout(timer)
          autoSettleTimers.delete(item.uid)
        }
        item.handover = 'conflict'
        item.handoverAt = at
        item.conflictReason =
          `原窗口于 ${at} 撤回补丁 ${item.patchNo}，其时复核结果已生成且交接仍在途中，` +
          '交接与撤回发生冲突；该笔未送达漏洞记录，列入退回范围，已生成结果保留可查资格依据。'
        changed = true
      } else if (item.handover === 'delivered') {
        item.withdrawnAfterDelivery = true
        const evidence = state.evidence.find((e) => e.itemUid === item.uid)
        if (evidence && !evidence.postDeliveryWithdrawnAt) {
          evidence.postDeliveryWithdrawnAt = at
          changed = true
        }
      }
    }
  }

  if (changed) commitBatchStore()
}

// 注册通用动作钩子：任何窗口通过统一动作流撤回补丁时都触发调和
registerActionHook((moduleKey, id, action, result) => {
  if (!result.ok) return
  if (moduleKey === 'patch' && action === '撤回记录') {
    reconcilePatchWithdrawal(id)
  }
})

// ===== 退回项再申请（严格排除已成功交接的笔次） =====
export interface ReapplyResult {
  ok: boolean
  message: string
  batch?: PatchBatch
  includedPatchNos: string[]
  excludedPatchNos: string[]
}

export function reapplyReturned(batchId: string): ReapplyResult {
  const state = getBatchState()
  const source = state.batches.find((b) => b.id === batchId)
  if (!source) {
    return { ok: false, message: '原批次不存在', includedPatchNos: [], excludedPatchNos: [] }
  }

  // 全局已成功交接链路（任何批次）作为复制黑名单
  const deliveredKeys = new Set(state.evidence.map((e) => e.dedupKey))
  const candidates = returnedItems(source.items)

  const included = candidates.filter(
    (item) => !deliveredKeys.has(evidenceDedupKey(item.patchId, item.vulnId)),
  )
  const excluded = source.items
    .filter((item) => item.handover === 'delivered' || deliveredKeys.has(evidenceDedupKey(item.patchId, item.vulnId)))
    .map((item) => item.patchNo)

  if (included.length === 0) {
    return {
      ok: false,
      message: '没有可再申请的退回项；已经成功交给漏洞记录的笔次不会复制到新批次。',
      includedPatchNos: [],
      excludedPatchNos: [...new Set(excluded)],
    }
  }

  const id = makeBatchId(state.batches.filter((b) => b.id.startsWith(`BATCH-${compactDay()}`)).length)
  const now = nowText()
  const newItems: BatchItem[] = included.map((src) => {
    const basis = assessQualification(livePatch(src.patchId), 'finalize', now)
    return {
      uid: `${id}:${src.patchId}`,
      patchId: src.patchId,
      patchNo: src.patchNo,
      targetVersion: src.targetVersion,
      appliedAt: src.appliedAt,
      patchEditor: src.patchEditor,
      vulnId: src.vulnId,
      cve: src.cve,
      packageName: src.packageName,
      severity: src.severity,
      scopeLabel: src.scopeLabel,
      finalizedBasis: basis,
      conclusion: '',
      reviewNote: '',
      reviewer: '',
      resultId: null,
      reviewedAt: null,
      reviewBasis: null,
      returnReason: null,
      handover: 'none',
      handoverStartedAt: null,
      handoverAt: null,
      receipt: null,
      conflictReason: null,
      withdrawn: basis.patchStatus === '已撤回',
      withdrawnAt: basis.patchStatus === '已撤回' ? now : src.withdrawnAt,
      withdrawnAfterDelivery: false,
      originBatchId: source.id,
      reappliedFromUid: src.uid,
    }
  })

  const newBatch: PatchBatch = {
    id,
    createdAt: now,
    finalizedAt: now,
    status: 'active',
    reviewer: source.reviewer,
    items: newItems,
    reapplyOf: source.id,
    reapplyNotice:
      `本批次为退回项再申请：仅包含未成功交接的 ${newItems.map((i) => i.patchNo).join('、')}；` +
      (excluded.length ? `已成功交给漏洞记录的 ${[...new Set(excluded)].join('、')} 未复制进本批次。` : '无已交接笔次被排除。'),
    submittedAt: null,
    submitSummary: null,
  }
  state.batches.push(newBatch)
  commitBatchStore()

  return {
    ok: true,
    message:
      `已生成再申请批次 ${id}，仅纳入 ${newItems.length} 个未成功交接的退回项` +
      (excluded.length ? `；已排除成功交接的 ${excluded.length} 笔：${[...new Set(excluded)].join('、')}` : '。'),
    batch: newBatch,
    includedPatchNos: newItems.map((i) => i.patchNo),
    excludedPatchNos: [...new Set(excluded)],
  }
}

// ===== 漏洞记录页：按原漏洞范围确认接收到的依据 =====
function upsertVulnReview(vulnId: number, note: string, reviewer: string): void {
  const state = getBatchState()
  const linked = state.evidence.filter((e) => e.vulnId === vulnId)
  const at = nowText()
  const record = {
    vulnId,
    cve: linked[0]?.cve ?? '',
    confirmedAt: at,
    reviewer,
    note,
    evidenceIds: linked.map((e) => e.id),
  }
  const existing = state.vulnReviews.find((r) => r.vulnId === vulnId)
  if (existing) Object.assign(existing, record)
  else state.vulnReviews.push(record)
}

/** 确认单条补丁依据（漏洞记录审核者继续检查后的结论） */
export function confirmEvidenceReview(
  evidenceId: string,
  note = '',
  reviewer = '审核者',
): BatchOutcome {
  const state = getBatchState()
  const evidence = state.evidence.find((e) => e.id === evidenceId)
  if (!evidence) return { ok: false, message: '没有找到该补丁依据' }
  evidence.vulnConfirmState = '已确认'
  evidence.vulnConfirmedAt = nowText()
  evidence.vulnConfirmNote = note
  if (evidence.vulnId != null) {
    // 同一漏洞范围下的依据全部确认后，登记该漏洞范围的复查确认
    const siblings = state.evidence.filter((e) => e.vulnId === evidence.vulnId)
    if (siblings.every((e) => e.vulnConfirmState === '已确认')) {
      upsertVulnReview(evidence.vulnId, note, reviewer)
    }
  }
  commitBatchStore()
  return { ok: true, message: `补丁 ${evidence.patchNo} 的依据检查结果已确认` }
}

export function confirmVulnReviews(
  vulnId: number,
  note = '',
  reviewer = '审核者',
): BatchOutcome {
  const state = getBatchState()
  const linked = state.evidence.filter((e) => e.vulnId === vulnId)
  if (linked.length === 0) {
    return { ok: false, message: '该漏洞记录暂未接收补丁复查依据' }
  }
  const at = nowText()
  for (const evidence of linked) {
    evidence.vulnConfirmState = '已确认'
    evidence.vulnConfirmedAt = at
    evidence.vulnConfirmNote = note
  }
  upsertVulnReview(vulnId, note, reviewer)
  commitBatchStore()
  return { ok: true, message: `已按原漏洞范围确认 ${linked.length} 笔补丁依据的检查结果` }
}
