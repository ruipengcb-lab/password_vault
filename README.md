# Local Password Vault

一个本地 PyQt6 密码保险箱。第一次打开会创建主密码；之后需要主密码解锁。

## 功能

- 本地保存密码记录
- 主密码解锁
- PBKDF2-HMAC-SHA256 派生密钥
- Fernet 认证加密保存数据
- 新建、编辑、删除、搜索记录
- 一键生成强密码
- 复制账号、密码、网址
- 20 分钟自动锁定
- 启动和校验主密码时联网获取真实时间
- 支持多个本地用户，下拉选择或创建用户，每个用户独立加密保存
- 用户可从预设头像中选择头像
- 未登录页可手动选择并匹配已有 `vault.json` 文件，方便移动位置或换电脑后找回
- 主密码输错 10 次后锁定，锁定时长逐级增加：5、15、30、60 分钟
- 锁定倒计时会随程序运行实时刷新

## 运行

双击：

```bat
run_password_vault.bat
```

或手动安装依赖后运行：

```bat
pip install -r requirements.txt
python password_vault_qt.py
```

## 打包

双击：

```bat
build_exe.bat
```

生成的程序在：

```text
dist\MiaoPasswordVault.exe
```

这个 exe 会使用 `assets\miao_chan_icon.ico`，所以在文件资源管理器和任务栏里都会显示喵酱密码箱的新图标。

## 数据位置

默认用户数据文件：

```text
password_vault_data/vault.json
```

其他用户数据文件：

```text
password_vault_data/users/<用户名>/vault.json
```

这个文件只保存 salt 和加密密文，不保存主密码。忘记主密码后无法恢复里面的记录。
