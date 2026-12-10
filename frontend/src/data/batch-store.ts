/**
 * 补丁批量复查批次的本地持久化。
 *
 * 与主数据 `build-trace-desk:entries` 分开存放：
 *   `build-trace-desk:patch-batch-review`
 * 同一浏览器的多个窗口（原窗口 / 接手人窗口）共享该存储，
 * 并通过 storage 事件互相刷新，模拟交接与撤回的跨窗口冲突。
 */
import type { BatchStoreState } from '@/data/batch-types'

const BATCH_STORAGE_KEY = 'build-trace-desk:patch-batch-review'
const STORE_VERSION = 1

function emptyState(): BatchStoreState {
  return { version: STORE_VERSION, seq: 0, batches: [], evidence: [], vulnReviews: [] }
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

function readStorage(): BatchStoreState {
  const fallback = emptyState()
  if (typeof window === 'undefined' || !window.localStorage) return fallback
  const raw = window.localStorage.getItem(BATCH_STORAGE_KEY)
  if (!raw) return fallback
  try {
    const parsed = JSON.parse(raw) as Partial<BatchStoreState>
    return {
      version: STORE_VERSION,
      seq: Number(parsed.seq) || 0,
      batches: Array.isArray(parsed.batches) ? (parsed.batches as BatchStoreState['batches']) : [],
      evidence: Array.isArray(parsed.evidence) ? (parsed.evidence as BatchStoreState['evidence']) : [],
      vulnReviews: Array.isArray(parsed.vulnReviews)
        ? (parsed.vulnReviews as BatchStoreState['vulnReviews'])
        : [],
    }
  } catch {
    return fallback
  }
}

let state: BatchStoreState = readStorage()
const listeners = new Set<() => void>()

function persist(): void {
  if (typeof window === 'undefined' || !window.localStorage) return
  try {
    window.localStorage.setItem(BATCH_STORAGE_KEY, JSON.stringify(state))
  } catch {
    // 存储不可用时仅保留内存态，不阻断页面操作
  }
}

/** 提交变更：落盘并通知所有订阅的视图 */
export function commitBatchStore(): void {
  persist()
  listeners.forEach((listener) => {
    try {
      listener()
    } catch {
      /* 单个视图刷新失败不影响其它订阅者 */
    }
  })
}

/** 供视图在订阅回调中读取最新状态（注意：返回的是活动对象，修改后必须 commit） */
export function getBatchState(): BatchStoreState {
  return state
}

export function subscribeBatchStore(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

/** 其它标签页写入后，本窗口从 localStorage 重新装载并通知视图 */
export function reloadBatchStoreFromStorage(): void {
  state = readStorage()
  listeners.forEach((listener) => {
    try {
      listener()
    } catch {
      /* ignore */
    }
  })
}

export function resetPatchBatchStore(): BatchStoreState {
  state = emptyState()
  commitBatchStore()
  return clone(state)
}

export function batchStorageKey(): string {
  return BATCH_STORAGE_KEY
}

// 跨窗口同步：原窗口撤回补丁 / 接手人提交交接时，另一个窗口能立即看到。
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key === BATCH_STORAGE_KEY) {
      reloadBatchStoreFromStorage()
    }
  })
}
