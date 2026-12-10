/**
 * 批量核对资源（懒加载）。
 *
 * 该模块通过 `await import('./patch-batch-resource')` 动态取得，
 * 只有在补丁管理页勾选补丁并点击「确定批次」之后，浏览器才会请求这份资源
 * （Vite 会把它拆成独立 chunk）；进入补丁管理页本身不会加载它。
 *
 * 内容是批量复查时使用的核对清单与冲突处理口径，批次工作区据此渲染检查项。
 */

export const BATCH_RESOURCE_ID = 'patch-batch-check-resource'
export const BATCH_RESOURCE_VERSION = 'patch-batch-check/v1.0.0'

export interface BatchCheckRule {
  id: string
  title: string
  detail: string
}

export interface BatchCheckResource {
  resourceId: string
  version: string
  /** 资源用途说明 */
  purpose: string
  /** 批量核对清单 */
  checklist: BatchCheckRule[]
  /** 可选复核结论 */
  conclusions: string[]
  /** 交接与撤回冲突的处理口径 */
  conflictPolicy: string
  /** 退回项再申请的去重口径 */
  dedupPolicy: string
}

export const BATCH_CHECK_RESOURCE: BatchCheckResource = {
  resourceId: BATCH_RESOURCE_ID,
  version: BATCH_RESOURCE_VERSION,
  purpose:
    '按批次确定时锁定的原漏洞范围（CVE 编号、受影响包、严重等级），逐项核对实际选中补丁的办理依据与当前状态。',
  checklist: [
    {
      id: 'scope',
      title: '核对原漏洞范围',
      detail: '确认补丁备注 / 关联记录中的 CVE 与漏洞记录一致，受影响包、严重等级未被扩大或替换。',
    },
    {
      id: 'patch-record',
      title: '核对补丁办理记录',
      detail: '核对补丁编号、目标版本、应用时刻与经手编辑，确认补丁确为实际选中的候选。',
    },
    {
      id: 'qualification',
      title: '核对保留资格的依据',
      detail: '查看复核生成 / 交接提交时刻的补丁状态快照：撤回发生前已完成且当时未撤回的部分，保留本次办理资格依据。',
    },
    {
      id: 'withdrawal-conflict',
      title: '核对撤回与交接冲突',
      detail: '交接途中补丁被撤回时，本次交接判为冲突、不予送达；撤回范围与真实已办结果在批次结果中分别列示。',
    },
    {
      id: 'handover-receipt',
      title: '交接漏洞记录并留存回执',
      detail: '核对通过的结果连同资格依据交接至对应漏洞记录，生成交接回执，供漏洞记录页接收。',
    },
    {
      id: 'reapply-dedup',
      title: '退回项再申请去重',
      detail: '再申请退回项时只纳入未成功交接的补丁；已成功交给漏洞记录的笔次不得复制进新批次。',
    },
  ],
  conclusions: ['核对通过', '退回补正'],
  conflictPolicy:
    '交接提交瞬间若补丁状态为「已撤回」，交接与撤回冲突：复核结果作为撤回前真实已办保留并可查依据，交接不写入漏洞记录，该补丁列入退回范围。',
  dedupPolicy:
    '以「补丁编号 + 关联漏洞」为去重键；任何批次中已成功送达漏洞记录的依据，在后续再申请批次中一律排除，不重复复制。',
}
