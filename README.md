# AgentGuard

Claude Code 的安全钩子：拦危险命令、密钥和隐私外发，提醒注入指令。

## 安装
在项目根目录运行：

    python3 agent_guard.py test
    python3 agent_guard.py install

装过上一版的，先删掉 `.claude/settings.json` 里旧的 hooks。

## 配置（可选）
新建 `.claude/agentguard.json`：

    {"mode": "monitor", "disabled": ["pii.phone"]}

`monitor` 只记录不拦截，适合第一周看误报。要拦截时改成 `enforce`。

## 查看记录
    python3 agent_guard.py report

## 局限
不分析 Python 等脚本的内容，编码或拼接过的命令可能漏过，PowerShell 覆盖很弱。它不能代替沙箱和低权限 Key。
