# Taikula's Repo

软件源：https://taikulayyds.github.io

## 上传 DEB：直接放入 debs/ 即可

将新包直接上传到 `debs/` 并提交到 **mina 分支**。Actions 自动读取包内 `Architecture`，而不是猜测文件名：

- `iphoneos-arm64` → `debs/iphoneos-arm64/`
- `iphoneos-arm64e` → `debs/iphoneos-arm64e/`

归档后先通过全部回归、全量 DEB、UTF-8 和站点哈希校验，再由机器人把移动提交回仓库并部署最新版。使用内置 `GITHUB_TOKEN`，不需要新增个人密钥，机器人提交不会触发自循环。已有子目录和历史包不重新整理；仍可直接上传到对应架构目录。

- 包内容不变；通常保留文件名，中文、空格或其它不安全文件名会按包内身份规范化为 `Package_Version_Architecture.deb`。
- 同架构目录存在同名包：若包字节或权限模式不同，新上传的有效包自动覆盖该目标；同字节同模式仍只去重。目标备份在本地临时目录，替换后照常全量验证，失败的任务不会提交或发布。
- 同一批次多个不同内容包若规范化到同一个目标名，则拒绝整批，避免依赖文件遍历顺序决定胜者。
- 未支持的架构（包括 `all`）、坏包、未知同版本不同内容冲突均停止，不猜测归档。
- 有并发上传时不强推、不覆盖他人提交，等待最新上传触发的 run；校验失败不提交移动、不发布半成品。
- 内部 `Version` 应递增，最新规则不依据上传时间。

## 自动生成和发布

- 原始 DEB（包括历史版本）保留在 `debs/`，生成器不改包、不执行安装脚本。
- 每次修改 DEB 后，Actions 从**全部原始 control** 读取字段并严格验证 UTF-8；不从旧 `Packages` 推断或猜补文字。
- 只将各 `Package + Architecture` 的 Debian 最新版本发布到 Pages，仓库仍保留旧版本。原有 CCBorder 两组同版本不同文件显式保留，未知歧义会拒绝发布。
- 原始中文按字节保留，只处理 ASCII 字段语法。发现坏 UTF-8、非法字段或校验和不一致即停止；不会将损坏数据替换成 `�` 后悄悄上线。
- `Packages` 及 gzip/bzip2/xz/zstd 四个压缩版本逐字一致，`Release` 同步生成 MD5/SHA1/SHA256/SHA512 校验。
- 站点采用 Actions 构建的 `_site` 发布，体积上限为 900 MB，避免整仓库历史 DEB 导致 Pages 超限。
- 仓库根的索引是本次修复快照；**线上权威索引为每次 Actions 从原包实时重建的产物**，不要手工修改索引。

本地验证：

```sh
sudo apt-get install python3 dpkg-dev zstd
python3 -m unittest discover -s tests -v
python3 scripts/build_repo.py --source . --output _site
python3 scripts/verify_site.py _site
```

校验失败不发布新站点，保留上次成功部署。所有历史 DEB 可继续从 GitHub 仓库下载；旧 Pages 直链不保证保留。
