/**
 * 补丁批量复查的纯领域计算：补丁↔漏洞范围关联、办理资格判定、
 * 批次结果分组与退回去重。不读写 localStorage，便于复用与核对。
 */
import type { EntryRow } from '@/data/types'
import type { BatchItem, QualificationBasis } from '@/data/batch-types'

const CVE_RE = /CVE-\d{4}-\d{4,}/gi

export function extractCves(text: unknown): string[] {
  if (text === null || text === undefined) return []
  const matches = String(text).match(CVE_RE) ?? []
  return [...new Set(matches.map((c) => c.toUpperCase()))]
}

export interface PatchVulnLink {
  vuln: EntryRow | null
  cve: string
  packageName: string
  severity: string
  scopeLabel: string
  matchBy: 'cve-in-patch-note' | 'patch-no-in-vuln-note' | 'none'
}

/**
 * 按「原来的漏洞范围」把候选补丁关联到漏洞记录：
 * 1) 补丁备注中的 CVE 命中漏洞编号（种子数据与业务备注的主要关联方式）；
 * 2) 漏洞备注中提到补丁编号；
 * 3) 都没有时返回空关联，由界面提示未锁定漏洞范围。
 */
export function linkPatchToVuln(patch: EntryRow, vulnRows: EntryRow[]): PatchVulnLink {
  const patchNo = String(patch['补丁编号'] ?? '').trim()
  const cves = extractCves(patch['备注'])

  for (const cve of cves) {
    const vuln = vulnRows.find((row) => String(row['漏洞编号'] ?? '').toUpperCase() === cve)
    if (vuln) {
      return {
        vuln,
        cve: String(vuln['漏洞编号'] ?? cve),
        packageName: String(vuln['受影响包'] ?? ''),
        severity: String(vuln['严重等级'] ?? ''),
        scopeLabel: `${String(vuln['漏洞编号'] ?? cve)} / ${String(vuln['受影响包'] ?? '')} / ${String(vuln['严重等级'] ?? '')}`,
        matchBy: 'cve-in-patch-note',
      }
    }
  }

  if (patchNo) {
    const vuln = vulnRows.find((row) => String(row['备注'] ?? '').includes(patchNo))
    if (vuln) {
      return {
        vuln,
        cve: String(vuln['漏洞编号'] ?? cves[0] ?? ''),
        packageName: String(vuln['受影响包'] ?? ''),
        severity: String(vuln['严重等级'] ?? ''),
        scopeLabel: `${String(vuln['漏洞编号'] ?? cves[0] ?? '未登记CVE')} / ${String(vuln['受影响包'] ?? '')} / ${String(vuln['严重等级'] ?? '')}`,
        matchBy: 'patch-no-in-vuln-note',
      }
    }
  }

  return {
    vuln: null,
    cve: cves[0] ?? '',
    packageName: '',
    severity: '',
    scopeLabel: cves[0] ? `${cves[0]} / 未匹配到漏洞记录` : '未关联漏洞范围',
    matchBy: 'none',
  }
}

export function nowText(): string {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

/**
 * 判定某一时刻补丁是否保留复查/交接资格，并生成可核对的依据文本。
 * 撤回（状态「已撤回」）是唯一的资格终止条件；草稿/待确认/已确认均可继续办理。
 */
export function assessQualification(
  patch: EntryRow | undefined,
  stage: QualificationBasis['stage'],
  capturedAt: string = nowText(),
): QualificationBasis {
  if (!patch) {
    return {
      capturedAt,
      patchStatus: '记录缺失',
      patchAbnormal: false,
      qualified: false,
      stage,
      reason: '补丁记录在数据层不存在，无法确认本次办理资格。',
    }
  }
  const status = String(patch.status ?? '')
  const abnormal = patch.abnormal === true
  const withdrawn = status === '已撤回'
  if (withdrawn) {
    return {
      capturedAt,
      patchStatus: status,
      patchAbnormal: abnormal,
      qualified: false,
      stage,
      reason: `取证时刻补丁状态为「${status}」，已落入撤回范围，本次复核/交接资格终止；撤回前已生成的结果仍作为真实已办保留。`,
    }
  }
  return {
    capturedAt,
    patchStatus: status,
    patchAbnormal: abnormal,
    qualified: true,
    stage,
    reason: `取证时刻补丁状态为「${status}」${abnormal ? '（带异常标记）' : ''}，尚未撤回，按批次原漏洞范围继续办理的资格成立。`,
  }
}

/** 交接去重键：同一补丁对同一漏洞链路只允许成功交接一次 */
export function evidenceDedupKey(patchId: number, vulnId: number | null): string {
  return `${patchId}:${vulnId ?? 'none'}`
}

/** 批次中处于「撤回范围」的条目：条目被标记撤回，或补丁记录当前已是已撤回 */
export function withdrawalItems(batchItems: BatchItem[], patchRows: EntryRow[]): BatchItem[] {
  return batchItems.filter((item) => {
    const live = patchRows.find((r) => Number(r.id) === item.patchId)
    return item.withdrawn || String(live?.status ?? '') === '已撤回'
  })
}

/** 真实已办结果：复核结果确实生成过（无论交接最终送达还是冲突） */
export function completedResultItems(batchItems: BatchItem[]): BatchItem[] {
  return batchItems.filter((item) => Boolean(item.resultId))
}

/** 已成功交给漏洞记录的条目 */
export function deliveredItems(batchItems: BatchItem[]): BatchItem[] {
  return batchItems.filter((item) => item.handover === 'delivered')
}

/**
 * 退回项：交接冲突（撤回打断）或审核结论为退回补正，且尚未成功送达。
 * 这些条目才允许进入「再申请退回项」。
 */
export function returnedItems(batchItems: BatchItem[]): BatchItem[] {
  return batchItems.filter(
    (item) =>
      item.handover !== 'delivered' &&
      (item.handover === 'conflict' || Boolean(item.returnReason) || item.conclusion === '退回补正'),
  )
}

/** 批次进度统计 */
export function batchProgress(items: BatchItem[]): {
  total: number
  reviewed: number
  delivered: number
  conflict: number
  returned: number
  withdrawn: number
  pending: number
} {
  return {
    total: items.length,
    reviewed: items.filter((i) => Boolean(i.resultId)).length,
    delivered: items.filter((i) => i.handover === 'delivered').length,
    conflict: items.filter((i) => i.handover === 'conflict').length,
    returned: returnedItems(items).length,
    withdrawn: items.filter((i) => i.withdrawn).length,
    pending: items.filter((i) => !i.resultId).length,
  }
}

/** 生成批次号：BATCH-YYYYMMDD-NNN（当天序号基于已有批次数） */
export function makeBatchId(existingCountToday: number): string {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, '0')
  const day = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}`
  return `BATCH-${day}-${String(existingCountToday + 1).padStart(3, '0')}`
}

export function makeSeqId(prefix: 'PR' | 'HR' | 'EVID', seq: number): string {
  return `${prefix}-${String(seq).padStart(6, '0')}`
}
