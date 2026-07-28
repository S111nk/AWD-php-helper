# AWD-php-helper
在混乱的AWD比赛中以速度取得首轮优势
## 项目结构

```
awd_tool/
├── main.py              # 入口
├── requirements.txt
├── core/
│   ├── ssh_ops.py       # SSH/SFTP 操作
│   ├── scanner.py       # PHP 木马扫描 & 注释处理
│   ├── snapshot.py      # 文件基线快照 & 完整性对比
│   └── attacker.py      # 批量 HTTP 攻击 & flag 提取
└── gui/
    └── main_window.py   # PyQt5 GUI（3个Tab）
```

## 安装依赖

```bash
pip install -r requirements.txt
```

## 启动

```bash
python main.py
```

## 功能说明

AWD比赛中可以用这个工具一键清除服务器中已知的木马，并且快速批量利用一句话进行权限维持，在开局就拿到大优势滚起雪球

### Tab 1：修复 / 权限维持

- 填写自己靶机的 SSH 信息，点击「一键扫描 & 修复」
- 自动递归扫描 Web 根目录下所有 `.php` 文件，匹配常见一句话木马特征（eval、assert、system、base64_decode 等）及隐藏文件名
- 可疑文件通过注释处理（在文件头插入 `exit()`），不删除原文件，避免误删
- 可上传自定义 webshell 到指定远程路径（权限维持）
- 可上传二进制文件并执行指定命令

### Tab 2：批量攻击

- 填写对手靶机 IP 范围（格式：`10.0.0.1-30` 或 `10.0.0.0/24`）
- 支持排除自己的 IP
- 内置针对 backup 源码的 eval 注入 payload
- 支持自定义 webshell 路径 + 参数名
- 多线程并发，进度条实时显示
- 「复制所有 Flag」一键复制到剪贴板

### Tab 3：文件监控

- 通过 SSH 建立靶机文件基线快照（所有 PHP 文件的 MD5）
- 快照保存为 JSON 文件，可跨会话加载
- 随时对比当前文件与基线，检测新增/修改/消失的文件
- 与 Tab1 正则扫描互补：正则抓特征，快照抓变化

## 扩展说明

- 新增 exploit：在 `core/attacker.py` 的 `EXPLOITS` 列表中追加
- 新增木马特征：在 `core/scanner.py` 的 `WEBSHELL_PATTERNS` 列表中追加
- 如需支持 Python 靶机（backup2 Flask 应用），可在 `core/attacker.py` 中添加对应路由的 payload
