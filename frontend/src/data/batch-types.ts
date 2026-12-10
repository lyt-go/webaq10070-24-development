/**
 * 补丁批量复查（patch → vuln）的批次、复核结果与交接依据模型。
 *
 * 业务链路：
 *   补丁管理勾选实际选中的补丁 → 确定批次（此时才加载批量核对资源）
 *   → 批次工作区按原漏洞范围逐项复核 → 生成复核结果
 *   → 交接到漏洞记录（交接途中可被原窗口撤回补丁打断）
 *   → 漏洞记录页接收补丁依据，按原漏洞范围继续确认。
 */

/** 单项交接状态：none 未交接 / in_flight 交接途中 / delivered 已送达 / conflict 交接冲突 */
export type HandoverState = 'none' | 'in_flight' | 'delivered' | 'conflict'

/** 复核结论 */
export type ReviewConclusion = '核对通过' | '退回补正'

/** 办理资格依据：记录某一时刻补丁是否仍具备复核/交接资格 */
export interface QualificationBasis {
  /** 取证时刻（本地时间字符串） */
  capturedAt: string
  /** 取证时补丁状态 */
  patchStatus: string
  /** 取证时补丁异常标记 */
  patchAbnormal: boolean
  /** 是否具备资格 */
  qualified: boolean
  /** 资格判定规则与结论说明 */
  reason: string
  /** 依据来源，例如 入批快照 / 复核生成 / 交接提交 */
  stage: 'finalize' | 'review' | 'handover'
}

/** 批次中的一条候选补丁 */
export interface BatchItem {
  /** 批次内唯一键：`${batchId}:${patchId}` */
  uid: string
  patchId: number
  patchNo: string
  targetVersion: string
  appliedAt: string
  patchEditor: string

  /** 关联到的原漏洞范围 */
  vulnId: number | null
  cve: string
  packageName: string
  severity: string
  scopeLabel: string

  /** 确定批次时的资格快照 */
  finalizedBasis: QualificationBasis

  /** 复核结果 */
  conclusion: ReviewConclusion | ''
  reviewNote: string
  reviewer: string
  resultId: string | null
  reviewedAt: string | null
  /** 复核结果生成时保留的办理资格依据（撤回前已完成部分的凭据） */
  reviewBasis: QualificationBasis | null
  /** 审核结论为退回补正时的原因 */
  returnReason: string | null

  /** 交接状态机 */
  handover: HandoverState
  handoverStartedAt: string | null
  handoverAt: string | null
  receipt: string | null
  conflictReason: string | null

  /** 撤回范围标记（由补丁记录当前状态 / 撤回动作钩子回填） */
  withdrawn: boolean
  withdrawnAt: string | null
  /** 撤回发生在交接成功送达之后 */
  withdrawnAfterDelivery: boolean

  /** 再申请来源批次 */
  originBatchId: string | null
  reappliedFromUid: string | null
}

/** 一个复查批次 */
export interface PatchBatch {
  id: string
  createdAt: string
  /** 点击「确定批次」的时刻；为空表示只是选择草稿（不会落库为正式批次） */
  finalizedAt: string | null
  status: 'active' | 'submitted'
  reviewer: string
  items: BatchItem[]
  /** 若本批次是「再申请退回项」产生的，记录原批次号 */
  reapplyOf: string | null
  /** 再申请时的去重说明（排除了哪些已交接笔次），供新批次页展示 */
  reapplyNotice?: string | null
  submittedAt: string | null
  submitSummary: string | null
}

/** 成功交接到漏洞记录的补丁依据（漏洞记录页接收的对象） */
export interface PatchEvidence {
  id: string
  /** 去重键 `${patchId}:${vulnId}`：已成功交接的链路不得在再申请中复制 */
  dedupKey: string
  batchId: string
  itemUid: string
  resultId: string
  receipt: string
  resourceVersion: string

  patchId: number
  patchNo: string
  targetVersion: string
  vulnId: number | null
  cve: string
  packageName: string
  severity: string

  conclusion: ReviewConclusion
  note: string
  reviewer: string
  reviewedAt: string
  deliveredAt: string

  /** 交接提交时刻的资格依据 */
  basis: QualificationBasis
  /** 原漏洞范围快照 */
  scope: { vulnId: number | null; cve: string; packageName: string; severity: string }[]

  /** 漏洞记录审核者后续确认状态 */
  vulnConfirmState: '待核对' | '已确认'
  vulnConfirmedAt: string | null
  vulnConfirmNote: string
  /** 若补丁在送达后被撤回，记录撤回时刻（依据本身仍保留） */
  postDeliveryWithdrawnAt: string | null
}

/** 漏洞记录侧按原范围完成的确认 */
export interface VulnReviewConfirm {
  vulnId: number
  cve: string
  confirmedAt: string
  reviewer: string
  note: string
  evidenceIds: string[]
}

export interface BatchStoreState {
  version: 1
  seq: number
  batches: PatchBatch[]
  evidence: PatchEvidence[]
  vulnReviews: VulnReviewConfirm[]
}

export interface BatchOutcome {
  ok: boolean
  message: string
  outcome?: 'delivered' | 'conflict' | 'none'
}
