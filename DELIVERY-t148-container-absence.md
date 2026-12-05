# 交付说明：`negative_data_rejection` 对"必需容器 query 参数整体缺席"的回归测试

- 任务编号：t148（网关 API 上线前负向模糊测试 / Schemathesis OpenAPI 负向用例）
- 交付日期：2026-12-06
- 交付物：**仅新增 1 个回归测试模块 + 本说明**；`src/` 下生产代码一行未改（验证期间曾临时套用本地检测补丁做"补齐态"核验，结束后已原样还原，见下文第 4 节）。
- 回归命令（任务指定）：`pytest test/specs/openapi/`
- 新增测试文件：`test/specs/openapi/negative/test_container_required_absence.py`（10 个测试项）

## 1. 背景与缺口

演示环境的网关接了一个**对所有请求一律返回 200** 的坏服务。Schemathesis 按 OpenAPI 文档生成负向用例，由 `negative_data_rejection` 检查判定"不合规输入必须被服务端以 4xx/5xx 拒绝"。在单参数 query 操作上实测：

| 现象 | 当前实现（基线） | 补齐检测后（参考行为） |
|---|---|---|
| 缺整个必需**字符串**参数（coverage `MISSING_PARAMETER`） | 报告 `AcceptedNegativeData`（对照，本就正常） | 仍报告 |
| 缺整个必需**数组**参数 —— coverage 缺席用例 | **零报告（被抑制）** | 报告 |
| 缺整个必需**数组**参数 —— fuzzing 去 `required` 变异 | **零报告（被抑制）** | 报告 |
| 缺整个必需**对象**参数 —— coverage 缺席用例 | **零报告（被抑制）** | 报告 |
| 缺整个必需**对象**参数 —— fuzzing 去 `required` 变异 | **零报告（被抑制）** | 报告 |
| 数组 `maxItems` 违规且数组在场、wire 可见 | 照常报告（对照） | 仍报告 |
| 宽容形态：数组值为空列表 `[]`（wire 上整个消失） | 不报告（有意宽容） | 仍不报告 |
| 宽容形态：数组被变异成标量文本（与单元素数组在 wire 上不可区分） | 不报告（有意宽容） | 仍不报告 |
| 宽容形态：对象被变异成字符串（wire 上读成 `key=value` 片段） | 不报告（有意宽容） | 仍不报告 |

根因位于 `src/schemathesis/specs/openapi/checks.py` 的序列化敏感 guard
`has_only_additional_properties_in_non_body_parameters`（及其调用的
`_negates_declared_parameter`）：array/object 参数走 metadata 分支，coverage
分支对容器参数不返回"存在真实否定"、fuzzing 分支对 `required` 关键字变异恒判
为"可能被序列化吃掉"，二者都落到循环末尾的 `return True`（"只有额外属性"），
于是 `negative_data_rejection` 的九个抑制条件之一命中，`AcceptedNegativeData`
不抛出。标量参数走 schema 复验分支，`query={}` 对 required 标量恒 invalid，
所以同场景照常报告——这正是题面"标量全报、容器盲区"的不对称来源。

本交付不修改该检测，只把上述验收面固化为可机判的回归测试。

## 2. 测试如何"驱动该检查在负向用例上的判定"

测试不是"起坏服务发个请求断言 200"那种旁证，而是直接驱动真实检查链路：

1. **检查级矩阵（确定性、秒级、主体）**：用 `schemathesis.openapi.from_dict`
   构造 4 个单参数 GET 操作（字符串对照、数组缺口、对象缺口、数组 maxItems
   对照）；按引擎真实产物的形态构造 `CaseMetadata`
   （`GenerationInfo(mode=NEGATIVE)` + `ComponentInfo(NEGATIVE)` +
   `PhaseInfo(COVERAGE/FUZZING, CoveragePhaseData/FuzzingPhaseData)`，fuzzing
   记录使用与引擎同构的 `schemathesis.core.mutations.Mutation`），通过
   `operation.Case(query=..., _meta=...)` 生成负向用例；响应使用
   `response_factory.core(status_code=200, ...)` 构造的真实
   `schemathesis.core.transport.Response`，请求 URL 按 form-explode 编码携带
   实际 query 拼写（空列表编码为无 query 对、重复数组值重复 key），代表那个
   一律 200 的坏服务。随后调用仓库注册的检查函数
   `schemathesis.specs.openapi.checks.negative_data_rejection(check_context(), response, case)`
   （与引擎执行的是同一个函数，内部经
   `OpenApiSchema.evaluate_negative_data` 进入完整 guard 链），以
   `pytest.raises(AcceptedNegativeData)` / 返回 `None` 作为判定。
   这套 harness 与仓库既有 `test/specs/openapi/test_checks.py` 中钉住同类行为
   的测试完全同型（`build_metadata`/`_mutation`/`check_context`/
   `response_factory` 范式）。
2. **引擎级端到端锚点（1 个测试）**：在测试内用 Flask 起一个真实的"全 200"
   网关（含 `/openapi.json` 与 4 个单参数路由），通过仓库夹具 `app_runner`
   托管线程服务器；`schemathesis.openapi.from_url(...)` 加载后用
   `schemathesis.engine.from_schema(schema).execute()` 跑真实引擎
   （固定 seed=42、仅负向模式、关闭 examples/stateful、fuzzing 预算 80），
   从 `ScenarioFinished.recorder.checks` 聚合所有 `negative_data_rejection`
   失败节点及其 case 元数据，断言 coverage `MISSING_PARAMETER` 对数组
   `tags`、对象 `filter`（以及标量对照 `key`）在坏服务 200 下都留下失败记录。

测试清单（10 项）：

| 测试项 | 断言 | 基线态 | 补齐态 |
|---|---|---|---|
| `test_required_container_parameter_absence_is_reported[array-coverage-missing-parameter]` | 抛 `AcceptedNegativeData` 且消息含 `tags` | **FAIL (DID NOT RAISE)** | PASS |
| `...[array-fuzzing-negate-required]` | 同上（fuzzing required 变异、query={}） | **FAIL (DID NOT RAISE)** | PASS |
| `...[object-coverage-missing-parameter]` | 同上（`filter`） | **FAIL (DID NOT RAISE)** | PASS |
| `...[object-fuzzing-negate-required]` | 同上 | **FAIL (DID NOT RAISE)** | PASS |
| `test_scalar_required_parameter_absence_is_reported` | 标量必需串缺席仍报告 | PASS | PASS |
| `test_visible_array_maxitems_violation_is_reported` | maxItems 在场违规仍报告 | PASS | PASS |
| `test_wire_ambiguous_container_shapes_remain_unreported[array-empty-list-vanishes]` | 检查返回 `None`（不报告） | PASS | PASS |
| `...[array-mutated-to-scalar-text]` | 不报告 | PASS | PASS |
| `...[object-mutated-to-string]` | 不报告 | PASS | PASS |
| `test_engine_reports_missing_container_parameters_against_always_200_service` | 引擎 recorder 中两个容器 coverage 缺席 facet 的 ndr 节点为 failure | **FAIL（断言列出两个缺失 facet）** | PASS |

范围纪律：除上表点名的场景外，本文件不对任何其他场景下"应当/不应当报告"
设断言（随机 fuzzing 产生的混合形态、多参数相邻 guard 等均未纳入）。

## 3. 环境与复现

- 操作系统：Windows 11 原生；CPython 3.12.7（任务专用虚拟环境
  `C:\projects\user_feedback\.venvs\t148-schemathesis`，以可编辑方式安装本
  仓库 `pip install -e ".[dev]"`，pytest 9.2.0、Flask 3.1.x 可用）。
  注意：系统 PATH 上的 `python` 是 Microsoft Store 别名占位，直接
  `python` 可能命中 Store 桩；请使用上述 venv 的
  `Scripts\python.exe`，或在自行准备的 CPython 3.12 环境中
  `pip install -e ".[dev]"`（至少需要 pytest、flask 及 Schemathesis 运行依赖）。
- 全程离线：测试只访问 `127.0.0.1` 临时端口与构造的假响应，不访问外网。
- 只跑新模块（秒级）：

  ```powershell
  C:\projects\user_feedback\.venvs\t148-schemathesis\Scripts\python.exe -m pytest `
    test/specs/openapi/negative/test_container_required_absence.py -v
  ```

- 任务回归命令（全目录）：

  ```powershell
  C:\projects\user_feedback\.venvs\t148-schemathesis\Scripts\python.exe -m pytest test/specs/openapi/
  ```

## 4. 三态核验记录（本人实测）

### 态 A：当前基线实现（生产代码未改动，即交付后的仓库状态）

命令：`python -m pytest test/specs/openapi/negative/test_container_required_absence.py -v`

结果：**`5 failed, 5 passed`**（约 9 秒），失败点与题面缺口逐一对位：

- 4 个容器缺席矩阵用例全部在 `pytest.raises(AcceptedNegativeData)` 处报
  `Failed: DID NOT RAISE AcceptedNegativeData`
  （`test_container_required_absence.py:222`）——即检查在缺口场景下静默；
- 引擎端到端用例失败，断言信息明确列出
  `coverage MISSING_PARAMETER for required array \`tags\`` 与
  `... object \`filter\`` 两个 facet 没有失败的 ndr 记录；当时采集到的失败
  签名只有标量对照 `GET /string-required` coverage `missing_parameter/key`
  与 `GET /array-max-items` fuzzing `tags` 等对照项，两个容器操作零失败记录。
- 5 个通过项正是：标量缺席对照、maxItems 在场对照、3 个宽容钉子
  （`[]`、数组→标量文本、对象→字符串）。

这满足"当前实现下断言容器缺席被报告的测试失败，标量与在场违规两类对照断言
通过，宽容场景断言不报告且通过"。

### 态 B：补齐检测后（临时套用最小检测补丁核验，补丁不属于交付物）

为验证"检测补齐后这批测试全绿"，在**本地工作树临时**应用了与任务参考修法
同语义的 1 文件补丁（在
`has_only_additional_properties_in_non_body_parameters` 内对"coverage
MISSING 参数且 `parameter not in value` 且 `parameter.is_required`"放行，并让
`_negates_declared_parameter` 在 fuzzing `required` 变异且参数已不在请求中时
返回 True；三类在场歧义分支一字未动），editable 安装即时生效。

- 新模块连续 3 次运行：均 **`10 passed`**（4.79s / 1.88s / 1.66s）。
- 全目录回归（补丁态，命令
  `python -m pytest test/specs/openapi/ -q --no-header -p no:cacheprovider --tb=short`，
  与任务指定命令仅差输出/缓存选项，`addopts` 同样生效）实跑 54 分 44 秒，
  汇总行：**`7798 passed, 17 skipped, 4 warnings`，全程 0 failed / 0 error**
  （日志 `work/t148-probes/_t148_my_fixed_openapi_fullsuite.log`）。基线
  `test/specs/openapi/` 目录既有钉数为 7788 passed / 17 skipped，本模块恰好
  新增 10 个测试项，7788 + 10 = 7798，逐位吻合；官方钉死的歧义抑制测试
  （单元素数组序列化、coverage 数组标量、空数组 wire 消失、对象类型变异、
  maxItems 报告、extras 抑制、标量报告等）全部保持通过。
- 关于进程退出码：该次运行 pytest 进程退出码为 1，但**没有任何测试失败**；
  原因是 syrupy 5.4.0 默认把 `523 snapshots passed. 2 snapshots unused.`
  中的 2 个未使用（孤儿/被 Windows 跳过用例关联的）快照计为
  `EXIT_STATUS_FAIL_UNUSED=1`（可用 `--snapshot-warn-unused` 降级为警告）。
  这是仓库既有的快照伪影，与本改动无关（新模块不使用快照；任务核验材料中
  基线与参考修法的分块运行也记录了同样的 "2 snapshots unused" RC=1 伪影）。
  判定回归是否全绿应以汇总行的 `failed/error` 计数为准（本次为 0）。
  （同一份参考修法在任务核验中也曾对 `test/specs/openapi/` 全目录跑齐
  7788 passed / 17 skipped / 0 failed，官方钉死的歧义抑制测试全部保持通过。）

核验完成后已执行 `git checkout -- src/schemathesis/specs/openapi/checks.py`
把生产代码还原到基线；最终 `git status --porcelain` 仅剩本新增测试文件与本
说明文档（及被忽略的 `__pycache__`/`.pytest_cache` 等运行产物）。评审/补齐
方在基线树上应用其检测修复后，按第 3 节命令应得到本模块 10 项全绿且全目录
无回归。

### 态 C：宽容场景在两态下均不报告

3 个宽容钉子在态 A 与态 B 的运行中均为 PASSED（见上表与第 4 节两次运行
汇总），证明补齐动作不会把"空列表 wire 消失 / 数组标量文本 / 对象字符串"
这三类可辩护歧义误判为"接受无效数据"。

## 5. 给补齐方的行为契约（供参考，不规定实现）

检测补齐只需让"**必需的 array/object query 参数整个没有出现在请求里**"这一
无歧义违规能穿过 `negative_data_rejection` 的 guard 链并抛出
`AcceptedNegativeData`（coverage 缺席与 fuzzing 去 required 两条 metadata
路径都要覆盖，数组与对象经同一容器类型判定）；同时必须保持：

- 参数**在场**但值形态在 wire 上可辩护的三类歧义继续被抑制（本文件 3 个
  钉子 + `test/specs/openapi/test_checks.py` 中既有钉死测试）；
- 标量必需缺席、数组 maxItems 等在场违规的既有报告能力不回退（本文件 2 个
  对照 + 既有套件）。
