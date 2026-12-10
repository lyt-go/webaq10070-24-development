/**
 * 数据动作后置钩子：让跨模块流程（如补丁撤回打断批量交接）
 * 在不修改通用状态流转主流程的前提下感知动作结果。
 */
import type { ActionResult } from '@/data/types'

export type ActionHook = (
  moduleKey: string,
  id: number,
  action: string,
  result: ActionResult,
) => void

const hooks = new Set<ActionHook>()

export function registerActionHook(hook: ActionHook): () => void {
  hooks.add(hook)
  return () => {
    hooks.delete(hook)
  }
}

export function emitActionHooks(
  moduleKey: string,
  id: number,
  action: string,
  result: ActionResult,
): void {
  hooks.forEach((hook) => {
    try {
      hook(moduleKey, id, action, result)
    } catch {
      // 钩子异常不得影响主动作回执
    }
  })
}
