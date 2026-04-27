# 云计算外包数据隐私保护演示平台

论文答辩演示系统，对比展示四种云计算数据隐私保护技术。

## 技术模块

| 模块 | 说明 |
|------|------|
| DDM 动态脱敏 | 按角色实时遮蔽手机号、身份证、姓名，原始数据不变 |
| AES-256 文件加密 | 上传文件只写密文到磁盘，明文永不落盘 |
| KMS 密钥管理 | 两层密钥体系（CMK 内存 + DEK 数据库），支持密钥轮转 |
| RBAC + 审计日志 | 四角色权限控制，所有关键操作自动记录 |

## 快速启动

### macOS（uv）

```bash
# 1. 安装依赖（自动创建 .venv）
uv sync

# 2. 初始化数据库（预置账号 + 演示文件）
uv run python init_db.py

# 3. 启动应用
uv run python app.py
# 访问 http://localhost:5001
```

### Windows（Python）

```bat
:: 1. 创建虚拟环境并安装依赖
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

:: 2. 初始化数据库
python init_db.py

:: 3. 启动应用
python app.py
```

## 预置账号

密码均为 `demo123`

| 用户名 | 角色 | 权限说明 |
|--------|------|---------|
| `normal_user_01` ~ `normal_user_08` | 普通用户 | 查看自己的信息（脱敏） |
| `admin` | 普通管理员 | 查看全部用户（脱敏） |
| `sec_admin` | 安全管理员 | 全部权限，含明文数据、KMS、审计日志 |

## 演示流程

以 `sec_admin` 登录，访问 **演示剧本**（`/demo`）页面，按 5 步引导完成演示：

1. 开启裸奔模式 → 展示无保护时数据泄露风险
2. 开启 DDM → 同一页面数据变为脱敏格式
3. 文件加密对比 → 密文（乱码）vs 解密内容（可读）
4. 审计日志 → 所有操作留痕，一清二楚
5. 密钥轮转 → DEK 重新加密，旧密钥状态变 rotated

## 注意事项

> ⚠️ 主密钥（CMK）仅存内存，应用重启后已上传文件将无法解密。
> 答辩期间请勿重启；如需重置，重新执行 `python init_db.py`。

## 技术栈

- **后端**：Flask 2.3 + SQLAlchemy + SQLite
- **加密**：pycryptodome（AES-256-CBC）
- **认证**：Flask-Login + bcrypt
- **前端**：Bootstrap 5 + Jinja2
- **测试**：pytest（32 个测试用例）
