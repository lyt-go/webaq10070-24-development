# 构建溯源审查台

登记构建产物溯源，核对编译版本中的依赖列表与签名摘要。

界面使用 Vue 3 + Vite + TypeScript。业务数据由
`frontend/src/data/` 下的本地数据层提供：首次打开用示例数据播种，之后的登记、筛选与状态流转
结果都持久化在浏览器 `localStorage` 里，刷新或重开浏览器都还在。dev server 已关掉自动打开页面，
启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端（唯一运行单元）
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/domain/           每个模块独立数据计算与状态逻辑
│   ├── src/api/local-service.ts   本地数据服务：列表、筛选、动作流转、导出
│   ├── src/data/             模块元数据 / 示例数据 / localStorage 持久化
│   └── vite.config.ts        dev server 配置（open: false，无 /api 代理）
├── .gitignore
└── docker-compose.yml
```

## 启动

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，需要自己访问。

生产构建：

```bash
cd frontend
npm run build
```

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 构建产物 | `artifact` | 构建产物 | 产物路径、编译版本、签名摘要 |
| 依赖清单 | `dep` | 依赖清单 | 包名、安装版本、许可类型 |
| 锁定文件 | `lock` | 锁定文件 | 文件路径、锁定算法、锁定版本 |
| 许可证审计 | `license` | 许可证审计 | 许可名称、使用范围、合规判定 |
| 漏洞记录 | `vuln` | 漏洞记录 | 漏洞编号、受影响包、严重等级 |
| 补丁管理 | `patch` | 补丁管理 | 补丁编号、目标版本、应用时刻 |
| 构建配置 | `config` | 构建配置 | 配置键、配置值、生效环境 |
| 流水线记录 | `pipeline` | 流水线记录 | 运行编号、触发人、执行时长 |
| 签名验证 | `sign` | 签名验证 | 签名对象、签名算法、验证结果 |
| 环境变量 | `env_var` | 环境变量 | 变量键、脱敏值、注入方式 |
| 镜像层 | `docker` | 镜像层 | 层摘要、创建指令、层体积 |
| 构建缓存 | `cache2` | 构建缓存 | 缓存键、命中次数、失效规则 |
| 回滚记录 | `rollback` | 回滚记录 | 回滚版本、原版本号、回滚原因 |
| 构建标签 | `tag` | 构建标签 | 标签名称、绑定提交、创建时刻 |
| 构建监控 | `monitor` | 构建监控 | 监控项、阈值、当前值 |
| 审计日志 | `audit` | 审计日志 | 操作人、操作名称、操作时刻 |
| 密钥扫描 | `secrets` | 密钥扫描 | 扫描对象、命中规则、处理方式 |
| 部署验证 | `deploy` | 部署验证 | 部署环境、验证脚本、通过标记 |

## 补丁批量复查

补丁管理支持勾选**实际选中**的候选补丁发起一批复查，并把复核依据交接给漏洞记录：

1. `/patch` 表格每行有勾选框（`data-testid="patch-select-<id>"`，表头 `patch-select-all`），顶部「批量复查选中补丁（N）」（`start-batch-review`）打开批次确认弹窗（`batch-create-modal`），其中按补丁备注中的 CVE / 漏洞备注中的补丁号锁定原漏洞范围。
2. 点击「确定批次」（`confirm-create-batch`）才落盘批次并**动态加载**批量核对资源 `src/domain/patch-batch-resource.ts`（Vite 独立 chunk，确定批次前浏览器不请求），随后进入 `/patch/batch/:batchId` 批次工作区（`PatchBatchView.vue`）。
3. 逐项填写复核结论并「生成复核结果」（`generate-result-<patchId>`）；结果先进入「交接中」（`handover-state`），可「完成交接」（`settle-handover-<patchId>`）或由定时器自动落定。交接提交时重新读取补丁当前状态：若补丁已「已撤回」，判定**交接冲突**（`handover-conflict`），结果作为撤回前真实已办保留并可展开「办理资格依据」（`item-basis-<patchId>`）；否则写入漏洞依据（`PatchEvidence`，含资格快照与回执）。
4. 「提交一批结果」（`submit-batch-results`）一次性处理所有仍可继续的条目；批次结果把**撤回范围**（`summary-withdrawal`）、**真实已办结果**（`summary-done`）、**退回项**（`summary-returned`）分区列示。
5. 「再申请退回项」（`reapply-returned`）只纳入未成功交接的退回项，并以 `补丁ID:漏洞ID` 为去重键排除所有已送达依据，新批次页显示排除说明（`reapply-notice`）。
6. `/vuln` 页顶部「补丁复查依据」面板（`patch-evidence-panel`）按原漏洞范围接收依据，可核对资格依据（`evidence-basis-<evidenceId>`），并按漏洞范围（`confirm-vuln-review-<vulnId>`）或单条依据（`confirm-evidence-<evidenceId>`）确认结果。

批次与依据持久化在 `localStorage` 键 `build-trace-desk:patch-batch-review`；补丁撤回等主数据动作经 `src/api/action-hooks.ts` 钩子调和在途交接，多窗口通过 `storage` 事件实时同步。

## 约定

- 所有模块共享 `frontend/src/views/WorkbenchView.vue|tsx`，读写统一走
  `frontend/src/api/local-service.ts`。
- 字段、状态、动作与流转目标集中在 `frontend/src/data/modules.ts`；示例数据在
  `frontend/src/data/seed.ts`。
- 状态流转由 `local-service.ts` 统一落盘，模块级字段校验和动作规则在
  `frontend/src/domain/<模块>.ts`，共享页面不写业务判断。
- 想回到初始数据：清掉浏览器里 `build-trace-desk:entries` 这一项，或调用 `resetModule(模块)`。
