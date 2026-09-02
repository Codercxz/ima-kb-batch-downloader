# IMA 知识库批量下载器

这是从旧对话项目中独立迁出的 IMA 下载器任务目录。后续开发以 `src/ima_qt_downloader.py` 为唯一主线，不应从旧项目目录继续修改。

## 目录

- `src/`：v3.7.0 主程序、登录信息捕获脚本和代理入口。
- `build/`：已改为相对路径的 PyInstaller 构建配置。
- `docs/`：使用说明、完整更新日志、技术记录及界面截图。
- `release/`：v3.7.0 发布压缩包和已解压的可运行版本。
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

## 构建

先安装 `requirements-build.txt`，然后在任务根目录执行：

```powershell
pyinstaller --clean --noconfirm .\build\ima_auth_proxy_v351.spec
pyinstaller --clean --noconfirm .\build\IMA后台批量下载器-v3.7.0.spec
```

登录信息写入 `%LOCALAPPDATA%\IMAKnowledgeDownloader`，不属于项目文件，不应提交、打包或复制到其他电脑。
