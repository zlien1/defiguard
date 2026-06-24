# DeFiGuard

面向 DeFi 资产安全的 Solidity 智能合约资产转移风险静态分析系统（课程项目原型）。

## 功能

- 上传 `.sol` 合约并自动分析
- AST 解析（solidity-parser）
- 6 条资产转移相关检测规则
- 风险评分引擎（100 - Σ权重）
- ECharts 可视化报告

## 快速开始

```bash
cd DeFiGuard
pip install -r requirements.txt
python app.py
```

浏览器访问 http://127.0.0.1:5000

## 目录结构

```
DeFiGuard/
├── app.py              # Flask 入口
├── config.py           # 配置
├── core/
│   ├── parser.py       # AST 解析
│   ├── analyzer.py     # 结构提取
│   ├── rules.py        # 检测规则
│   ├── detector.py     # 规则调度
│   ├── graph.py        # 调用图
│   └── report.py       # 报告与评分
├── templates/          # Jinja2 模板
├── static/             # CSS / JS / ECharts
├── samples/            # 示例合约
├── uploads/            # 上传目录
├── reports/            # JSON 报告
└── tests/              # 单元测试
```

## 检测规则

| 规则 | 说明 | 权重 |
|------|------|------|
| RULE001 | 危险 transfer / send / call{value} | 10 |
| RULE002 | 低级调用 call/delegatecall 等 | 30 |
| RULE003 | CEI 违反（外部调用后写状态） | 25 |
| RULE004 | 重入风险 | 40 |
| RULE005 | 资产函数缺少权限控制 | 20 |
| RULE006 | 资产函数识别（信息） | 0 |

## 运行测试

```bash
cd DeFiGuard
python -m pytest tests/ -v
```

## 技术栈

Python 3.12 · Flask · solidity-parser · NetworkX · Bootstrap · ECharts
