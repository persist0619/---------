# 云计算外包数据隐私保护演示平台 — 设计文档

**日期：** 2026-04-27  
**用途：** 论文答辩演示，对比展示四种数据隐私保护技术  
**技术栈：** Flask + SQLAlchemy + SQLite + Bootstrap + Jinja2

---

## 一、项目目标

构建一个可在答辩现场实时演示的 Web 平台，让评委能**一眼看懂**每项隐私保护技术的作用。演示核心逻辑：

> 裸奔模式（风险暴露）→ 开启各项保护 → 展示保护效果 → 切回裸奔对比

---

## 二、文件结构

```
项目根目录/
├── app.py              # Flask 启动入口、应用初始化
├── models.py           # 数据库表定义（SQLAlchemy ORM）
├── auth.py             # 登录、角色校验、会话管理
├── ddm.py              # 动态脱敏逻辑
├── crypto.py           # AES-256 加密/解密
├── kms.py              # 密钥管理模拟
├── audit.py            # 审计日志记录
├── routes.py           # 所有页面路由
├── init_db.py          # 数据库初始化脚本
├── config.py           # 应用配置（含 MySQL 切换占位）
├── templates/
│   ├── base.html       # 公共导航栏、角色徽章、裸奔警告横幅
│   ├── login.html
│   ├── dashboard.html  # 首页（按角色显示不同内容）
│   ├── users.html      # DDM 演示页
│   ├── files.html      # 加密存储演示页
│   ├── security.html   # KMS 安全中心
│   ├── audit.html      # 审计日志页
│   ├── config.html     # 系统开关配置页
│   └── demo_script.html# 演示剧本引导页
├── uploads/            # 存放加密密文文件（.enc）
└── docs/
    └── superpowers/specs/  # 本文档所在位置
```

**数据库切换占位（config.py）：**
```python
# 当前使用 SQLite（零配置）
SQLALCHEMY_DATABASE_URI = "sqlite:///app.db"
# 切换 MySQL 只需替换此行：
# SQLALCHEMY_DATABASE_URI = "mysql://user:pass@localhost/dbname"
```

---

## 三、数据库设计

### 3.1 users — 账号表
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| username | String(50) | 登录名，唯一 |
| password_hash | String(128) | bcrypt 哈希 |
| role | String(20) | user / admin / security_admin |
| created_at | DateTime | |

### 3.2 user_profiles — 敏感信息表（DDM 演示核心）
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| user_id | FK→users | |
| real_name | String(50) | 姓名 |
| phone | String(20) | 手机号（明文存储，脱敏由 DDM 处理） |
| id_card | String(20) | 身份证号 |
| email | String(100) | 邮箱 |

### 3.3 encrypted_files — 加密文件表
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| filename | String(200) | 原始文件名 |
| stored_path | String(300) | 磁盘密文路径（.enc 文件） |
| file_size | Integer | 原始文件大小（字节） |
| uploader_id | FK→users | |
| dek_id | FK→kms_keys | 加密此文件使用的数据密钥 |
| uploaded_at | DateTime | |

### 3.4 kms_keys — 密钥管理表
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| key_alias | String(100) | 密钥别名（如"主密钥-v1"） |
| encrypted_dek | Text | DEK 密文（用主密钥 CMK 加密后存储） |
| key_status | String(20) | active / rotated / disabled |
| created_at | DateTime | |
| rotated_at | DateTime | 轮转时间，可为空 |

### 3.5 audit_logs — 审计日志表
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| user_id | FK→users | 操作者（可为空，记录未登录访问） |
| action | String(50) | 见操作类型枚举 |
| target | String(200) | 操作对象描述 |
| ip_address | String(50) | |
| result | String(20) | SUCCESS / DENIED |
| created_at | DateTime | |

**操作类型枚举：**
- `LOGIN_SUCCESS` / `LOGIN_FAIL`
- `VIEW_PLAINTEXT` / `VIEW_MASKED`
- `UPLOAD_FILE` / `DOWNLOAD_FILE`
- `KEY_ROTATE` / `KEY_GENERATE`
- `CONFIG_CHANGE`（DDM开关、裸奔模式切换）
- `PERMISSION_DENIED`

### 3.6 system_config — 系统开关表
| 字段 | 类型 | 说明 |
|------|------|------|
| id | Integer PK | |
| key | String(50) | 配置项名（如 ddm_enabled） |
| value | String(20) | "true" / "false" |
| updated_by | FK→users | |
| updated_at | DateTime | |

**预置配置项：**
- `ddm_enabled`：DDM 脱敏总开关
- `naked_mode`：裸奔模式开关（关闭所有保护）

---

## 四、角色权限矩阵

| 功能 | 未登录 | 普通用户(user) | 普通管理员(admin) | 安全管理员(security_admin) |
|------|--------|--------------|-----------------|--------------------------|
| 查看用户列表 | ✗ | 仅自己 | 全部（脱敏） | 全部（明文） |
| 查看手机号/身份证明文 | ✗ | ✗ | ✗ | ✓ |
| 上传文件 | ✗ | ✓ | ✓ | ✓ |
| 查看文件密文/解密对比 | ✗ | 仅自己 | 仅自己 | 全部 + 密文对比 |
| 审计日志 | ✗ | ✗ | ✗ | ✓ |
| KMS 安全中心 | ✗ | ✗ | ✗ | ✓ |
| 系统开关（DDM/裸奔） | ✗ | ✗ | ✗ | ✓ |
| 演示剧本页 | ✗ | ✗ | ✗ | ✓ |

---

## 五、初始化数据（init_db.py）

**账号（密码均为 demo123）：**
| 用户名 | 角色 | 说明 |
|--------|------|------|
| normal_user_01~08 | user | 8个普通用户（每人含完整敏感信息） |
| admin | admin | 普通管理员（含敏感信息） |
| sec_admin | security_admin | 安全管理员（含敏感信息） |

共10个账号，每人都有对应的 user_profiles 记录，用于演示脱敏对比。

**预置加密文件（1个）：**
init_db.py 自动上传一个示例文本文件并加密存储，保证答辩时无需手动上传即可直接演示密文/解密对比。

> ⚠️ **演示注意：** 主密钥(CMK)仅存内存，应用重启后CMK重新生成，已上传文件将无法解密。答辩演示期间请勿重启应用；如需重置，执行 `python init_db.py` 重新初始化。

---

## 六、四大核心模块

### 6.1 动态脱敏 DDM（ddm.py）

**原理：** 数据明文存数据库，查询时根据角色实时处理后返回，不修改原始数据。

```
mask_phone(phone, role):
  security_admin → "13866661234"     原文
  admin          → "138****1234"     中段遮蔽
  user           → "138****1234"     同上

mask_id_card(id_card, role):
  security_admin → "110101199001011234"
  admin/user     → "1101**********34"
```

**DDM 开关效果：**
- 开启时：角色决定能看到什么
- 关闭时（裸奔）：所有人看到明文，页面顶部红色横幅警告 `⚠️ 警告：当前处于裸奔模式，数据保护已关闭`

### 6.2 AES-256 文件加密（crypto.py）

**原理：** 文件上传 → 内存中 AES-256-CBC 加密 → 只写密文到磁盘，明文永不落盘。

```
加密流程：
  读取上传文件内容（内存）
  生成随机 IV（16字节）
  AES-256-CBC 加密
  写入 uploads/<uuid>.enc（IV + 密文）

解密流程：
  读取 .enc 文件
  提取 IV + 密文
  解密还原原始内容
  直接返回浏览器（不写磁盘）
```

**文件管理页演示对比（安全管理员视角）：**
```
[文件名]      [上传者]  [操作]
report.pdf    张三      [查看解密内容] [查看磁盘密文]

左面板：解密后正常内容（文字可读）
右面板：.enc 文件 hex 编码（乱码）
```

### 6.3 KMS 密钥管理模拟（kms.py）

**两层密钥体系：**
```
主密钥 CMK：应用启动时随机生成，仅存内存，永不写磁盘
数据密钥 DEK：每个文件一个 DEK，用 CMK 加密后存数据库

加密文件时：
  生成随机 DEK → 用 DEK 加密文件 → 用 CMK 加密 DEK → 存 encrypted_dek 到数据库

解密文件时：
  取 encrypted_dek → 用内存 CMK 解密得 DEK → 用 DEK 解密文件
```

**安全中心页面展示：**
```
主密钥状态: ● 活跃（内存中，不可导出）
─────────────────────────────────
数据密钥列表：
  DEK-001  状态:active  加密文件数:3  [轮转] [禁用]
  DEK-002  状态:active  加密文件数:1  [轮转] [禁用]

[生成新主密钥]  [导入自定义密钥(BYOK)]  [全量密钥轮转]
```

**密钥轮转流程：** 生成新 CMK → 用旧 CMK 解密所有 DEK → 用新 CMK 重新加密所有 DEK → 旧 CMK 从内存销毁。

### 6.4 审计日志（audit.py）

**记录时机：** 每次关键操作自动调用 `log_action()`，无需手动触发。

**审计日志页功能（仅安全管理员）：**
- 按用户名筛选
- 按操作类型筛选
- 按时间段筛选
- `DENIED` 和 `VIEW_PLAINTEXT` 操作红色高亮显示

---

## 七、页面清单

| 页面 | 路径 | 访问权限 | 核心演示内容 |
|------|------|---------|------------|
| 登录 | `/login` | 所有人 | 角色切换入口，4类账号 |
| 首页 | `/` | 登录后 | 按角色显示不同欢迎视图和权限提示 |
| 用户信息 | `/users` | 登录后 | DDM 脱敏对比，裸奔横幅 |
| 文件管理 | `/files` | 登录后 | 上传/下载，密文/解密对比面板 |
| 安全中心 | `/security` | 仅安全管理员 | KMS 密钥状态、轮转操作 |
| 审计日志 | `/audit` | 仅安全管理员 | 操作记录查询、高亮异常 |
| 系统配置 | `/config` | 仅安全管理员 | DDM 开关、裸奔模式切换 |
| 演示剧本 | `/demo` | 仅安全管理员 | 5步引导演示全流程 |

---

## 八、演示剧本（/demo 页面）

```
步骤 1：裸奔模式风险展示
  操作：关闭 DDM，开启裸奔模式
  效果：以普通用户登录，可看到所有人明文数据
  讲解："这就是没有任何保护时，数据库泄露后的效果"

步骤 2：开启 DDM 保护
  操作：开启 DDM
  效果：同一页面，数据变为脱敏格式
  讲解："开启脱敏后，普通用户只能看到 138****1234"

步骤 3：文件加密对比
  操作：上传一个 PDF 文件
  效果：展示磁盘密文（乱码）vs 解密内容（可读）
  讲解："即使拖走数据库文件，打开也是乱码"

步骤 4：审计追踪
  操作：查看审计日志
  效果：展示刚才所有操作的完整记录
  讲解："谁在什么时候看了什么，一清二楚"

步骤 5：密钥轮转
  操作：触发密钥轮转
  效果：DEK 重新加密，旧密钥状态变 rotated
  讲解："主密钥只在内存，云厂商也拿不到明文密钥"
```

---

## 九、依赖清单

```
Flask>=2.3
Flask-SQLAlchemy>=3.0
Flask-Login>=0.6
pycryptodome>=3.18    # AES-256
bcrypt>=4.0           # 密码哈希
```

启动命令：
```bash
pip install -r requirements.txt
python init_db.py     # 初始化数据库和预置数据
python app.py         # 启动，访问 http://localhost:5000
```
