# IMA 知识库批量下载器

### 加入了一个IMA研报分享知识库，发现右键没有批量下载知识库内文件的方式，网上搜了一下都是收费的下载器，所以做了这个IMA批量下载器，非盈利性质

### 欢迎大家在ISSUES中积极提出使用过程中的反馈，24小时内优化
## 目录

- `src/`：v3.8.0 主程序、登录信息捕获脚本和代理入口。
- `build/`：已改为相对路径的 PyInstaller 构建配置。
- `docs/`：使用说明、完整更新日志、技术记录及界面截图。
- `release/`：v3.8.0 发布压缩包和已解压的可运行版本。
- `verification/`：最后一次真实流程验证记录。
- `references/`：用户提供的三份参考软件及对应静态分析资料。
- `archive/`：旧版源码和历史构建配置，只用于回溯。

## 开发入口

```powershell
cd C:\Users\Szy1337\Documents\PJ\IMA知识库批量下载器
python -m pip install -r requirements.txt
python .\src\ima_qt_downloader.py
```

## 自动验证

```powershell
python .\src\ima_qt_downloader.py --ui-smoke-test
python .\src\ima_qt_downloader.py --product-smoke-test
python .\src\ima_qt_downloader.py --dedupe-smoke-test
python .\src\ima_qt_downloader.py --permission-smoke-test
python .\src\ima_qt_downloader.py --secure-media-smoke-test
python .\src\ima_qt_downloader.py --advanced-download-smoke-test
```

新增专项回归：`python .\verification\test_v380.py`。

## 构建

先安装 `requirements-build.txt`，然后在任务根目录执行：

```powershell
pyinstaller --clean --noconfirm .\build\ima_auth_proxy_v351.spec
pyinstaller --clean --noconfirm .\build\IMA后台批量下载器-v3.8.0.spec
```

v3.8.0 使用独立侧栏导航，资料先加入待下载列表，再按提交时保存的目录与参数执行。

通过候选 EXE 的六组测试与指定知识库真实回归后，可运行 `python .\build\package_release.py` 生成发布包。

登录信息使用 Windows DPAPI 加密写入 `%LOCALAPPDATA%\IMAKnowledgeDownloader`，不属于项目文件，不应提交、打包或复制到其他电脑。

## 许可证

本项目自身的源码采用 [MIT 许可证](LICENSE)，版权归 Codercxz（2026）。

### 第三方依赖

发布压缩包由 PyInstaller 打包，内含以下第三方组件。各组件的许可证原文随包分发，位于 `THIRD_PARTY_LICENSES/` 下对应的 `*.dist-info/licenses/` 目录中。

运行时依赖（`requirements.txt`）：

| 组件 | 许可证 |
| --- | --- |
| PySide6 / shiboken6 | LGPL-3.0 或 Qt 商业许可（双授权） |
| requests | Apache-2.0 |
| cryptography 50.0.2 | Apache-2.0 或 BSD-3-Clause |

打包进发布版的组件（`requirements-build.txt` 及其传递依赖）：

| 组件 | 许可证 |
| --- | --- |
| mitmproxy 12.3.1 | MIT |
| WinDivert（`WinDivert64.sys` 等驱动与 DLL） | LGPL-3.0 或商业许可（双授权） |
| pydivert | LGPL-3.0 |
| flask 3.1.3 / werkzeug 3.1.8 / click 8.4.2 / markupsafe 3.0.3 / itsdangerous 2.2.0 | BSD-3-Clause |
| h2 4.3.0 | MIT |
| attrs 26.1.0 / argon2-cffi 25.1.0 / service-identity 26.1.0 | MIT |

PyInstaller 本身采用 GPL-2.0 并附带 bootloader 例外条款，该例外明确允许用它打包的程序采用任意许可证，因此不影响本项目的 MIT 授权。

### 关于 LGPL 组件

PySide6/Qt 与 WinDivert 以 LGPL-3.0 形式使用，均为动态链接，未做任何修改。LGPL-3.0 要求使用者能够用自行修改的版本替换这些库，本仓库通过公开 `build/` 下的 PyInstaller 构建配置和上述《构建》一节的完整构建步骤来满足该要求：替换对应的库文件后重新执行构建即可得到使用自定义版本的可执行程序。

LGPL-3.0 许可证原文见 [www.gnu.org/licenses/lgpl-3.0.html](https://www.gnu.org/licenses/lgpl-3.0.html)。

