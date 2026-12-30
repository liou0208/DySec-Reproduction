# DySec復刻與跨環境驗證：以安裝期間動態行為偵測PyPI惡意套件

高等密碼學期末專題｜劉宸竣（M1597230）

影片：https://youtu.be/WccY3h_g7Hg


---

## 一、研究概述

### 1. 研究目的

`pip install`會在安裝階段直接執行套件內的程式，惡意套件因此能竊取私鑰、API金鑰與憑證，破壞密碼系統依賴的金鑰保密性。DySec［1］在安裝期間記錄六類系統行為、抽出36個特徵，以隨機森林偵測PyPI惡意套件，論文報告測試集準確率95.99%。動態行為會受錄製環境影響，因此本研究以三個實驗回答四個研究問題：

| 研究問題 | 對應實驗 |
|---|---|
| 研究問題1（可重現性）：作者的紀錄能否重現論文的四個模型？ | 實驗一 |
| 研究問題2（跨環境）：換成自己錄的資料，作者模型還能直接用嗎？ | 實驗一 |
| 研究問題3（特徵）：六類特徵中哪一類最有用？ | 實驗二 |
| 研究問題4（真實世界）：500個真實新套件的誤報與漏報各有多少？ | 實驗三 |

### 2. 參考論文

1. S. T. Mehedi, C. Islam, G. Ramachandran, and R. Jurdak, "DySec: A machine learning-based dynamic analysis for detecting malicious packages in PyPI ecosystem," *IEEE Trans. Inf. Forensics Security*, vol. 21, pp. 1316-1331, Jan. 2026.
2. S. T. Mehedi, R. Jurdak, C. Islam, and G. Ramachandran, "QUT-DV25: A dataset for dynamic analysis of next-gen software supply chain attacks," in *Proc. NeurIPS Datasets and Benchmarks Track*, 2025, arXiv:2505.13804.

### 3. 系統架構（隔離錄製環境的協定）

![隔離錄製環境](docs/fig1_sandbox.png)

1. 每個套件一個Docker容器，用完即刪，限制CPU、記憶體與時間；最多安裝3次，安裝後觀察30秒。
2. 虛擬機只有host-only網路，對外只能經白名單代理存取PyPI。
3. 其他連線由假DNS與假伺服器接住，記下目的主機後擋下。
4. 惡意樣本只留在虛擬機內，回傳Windows的只有文字特徵檔。

### 4. 方法

- **特徵**：六類紀錄共36個特徵（Filetop 5、Install 3、Opensnoop 7、TCP 5、System Call 6、Pattern 10）。
- **編碼器**：依作者程式與論文還原。文字欄位以CountVectorizer取2～3個詞的n-gram，系統呼叫欄位轉成二元操作標記，數值欄位做Min-Max縮放，每一欄獨立編碼，共約12萬維稀疏特徵。
- **模型**：論文的隨機森林（RF）、決策樹（DT）、線性支援向量機（SVM）、梯度提升（GB）。DT深度8、線性SVM（C＝1）、GB為100棵樹、深度5；RF最大深度16、每次分裂取5%特徵，在作者的測試集上得到96.12%，凍結後稱為「作者RF」，供跨環境比較。
- **協定**：70%訓練、15%驗證、15%測試，訓練資料內做5折交叉驗證，測試集只測一次，亂數種子42。來源二沿用作者程式的切分比例與亂數種子；來源三以套件專案分組切分，避免同一套件的變體同時出現在訓練與測試中；判定門檻在驗證集上選定（使Recall達95%），測試集與真實世界沿用同一門檻。
- **三個來源**：來源一＝論文數值；來源二＝作者的QUT-DV25紀錄在本研究電腦重跑；來源三＝本研究隔離環境錄製的紀錄（12,441筆，清理後11,658筆）。
- **真實世界測試**：500個訓練時沒看過的新套件（良性250、惡意250）。

### 5. 研究成果

**實驗一：三個來源的測試集準確率（%）**

| 模型 | 來源一：論文 | 來源二：作者紀錄 | 來源三：本研究紀錄 |
|---|---|---|---|
| RF | 95.99 | 96.12 | 94.86 |
| DT | 94.02 | 92.99 | 92.49 |
| SVM | 95.28 | 96.96 | 83.89 |
| GB | 94.11 | 98.13 | 95.44 |

**實驗一（續）：500個未見過的真實套件**

| 模型 | 準確率 | Precision | Recall | 誤報率 |
|---|---|---|---|---|
| 論文RF（1,000筆） | 96.8% | 0.974 | 0.962 | 2.63% |
| 作者RF直接用在本研究環境 | 82.4% | 0.787 | 0.888 | 24.0% |
| 本研究RF（同環境重新訓練） | 92.2% | 0.982 | 0.860 | 1.6% |
| 本研究GB（同環境重新訓練） | 90.8% | 0.990 | 0.824 | 0.8% |

**實驗二：RF只用單一類特徵（測試集準確率%）**

| 特徵類別 | 論文 | 作者紀錄 | 本研究紀錄 |
|---|---|---|---|
| Filetop | 92.0 | 91.4 | 85.3 |
| Install | 69.5 | 66.0 | 65.9 |
| Opensnoop | 93.6 | 94.7 | 95.8 |
| TCP | 83.7 | 83.2 | 80.2 |
| System Call | 88.5 | 86.0 | 78.6 |
| Pattern | 94.6 | 87.0 | 80.0 |
| 全部36個 | 96.0 | 96.1 | 94.9 |

註：論文欄照論文Table V原文列出；作者程式輸出顯示System Call與Pattern兩欄可能互換。

**實驗三：混淆矩陣（500個未見過的真實套件）**

![混淆矩陣](docs/fig4_confusion.png)

**評估干擾**：只比第1次就安裝成功的套件時，RF誤報率約6.9%，表中的1.6%偏樂觀；良性：惡意＝5：1時，Precision為作者RF 0.425、本研究RF 0.915、GB 0.954。

**安全分析**：204個惡意套件嘗試連往外部主機，全部被記錄並擋下，沒有任何一筆連到真實網際網路。這是「功能測試通過」，不代表已證明能抵抗所有逃逸手法（例如核心漏洞或容器逃逸）。

**結論**：DySec的行為特徵有效，但模型須在相同環境重新訓練，並注意安裝結果分布造成的捷徑。

### 6. 限制

1. 觀察時間30秒，短於論文的120秒；只做安裝、沒有import，延遲觸發或import時才執行的惡意程式可能看不到。
2. 訓練資料中安裝成功的惡意只有約1,700筆，且沒有wheel格式的套件。
3. 只在一個虛擬機環境錄製，真實世界良性樣本只有250筆（第1次就成功的只有58筆），誤報率的信賴區間仍寬。
4. 36個特徵不包含DNS查詢等資訊。

---

## 二、技術成果

| 類別 | 檔案 | 內容 | 本人貢獻 |
|---|---|---|---|
| 核心演算法 | `src/preprocessing.py` | 編碼器（依作者程式與論文還原） | ✓ |
| | `src/models.py`、`experiments/reference/training_config.json` | 四個模型與參數 | ✓ |
| | `src/feature_schema.py` | 36個特徵欄位 | ✓ |
| | `src/__init__.py`、`src/common.py` | 共用函式 | ✓ |
| 協定（隔離錄製環境） | `fakenet_pilot/vm/setup_fakenet.sh` | 隔離網路與防火牆：容器只能連到PyPI代理，DNS與其他連線導向假伺服器，其餘丟棄 | ✓ |
| | `fakenet_pilot/vm/fakenet.py` | 假DNS與假伺服器 | ✓ |
| | `rw250_vm/vm/pypi_proxy_v3.py` | PyPI白名單代理 | ✓ |
| | `vm_transfer/scripts_vm/record_one_par.sh` | 單一套件錄製流程 | ✓ |
| | `vm_transfer/scripts/extract_features.py` | 原始紀錄轉成36個特徵（依作者公開的原始樣本重建） | ✓ |
| 驗證程式 | `run_all.py`、`run_all.bat` | 一鍵驗證：依序執行下面兩支程式，逐項比對報告數字 | ✓ |
| | `paper_rerun_20261225/retrain_author_rf_9612.py` | 重新訓練來源二的RF | ✓ |
| | `video_20261229/eval/video_eval.py` | 由儲存的分數重算混淆矩陣（影片中執行的程式） | ✓ |

協定類的五支程式在錄製用的虛擬機內執行（需要BCC、Docker與錄製環境），不在下面的驗證步驟中。

DySec的方法、四個模型與36個特徵定義來自論文［1］；QUT-DV25紀錄來自作者公開資料［2］，不放在本儲存庫。惡意套件樣本、原始紀錄、虛擬機映像與含惡意套件名稱的特徵表也不上傳。

---

## 三、執行及驗證說明

- **語言與版本**：Python 3.12.10
- **所需套件**：scikit-learn 1.9.1、pandas 3.1.1、NumPy 2.5.5、SciPy 1.18.1（見`requirements.txt`）
- **安裝**：

```bash
pip install -r requirements.txt
```

**一鍵驗證**：Windows雙擊`run_all.bat`，或執行

```bash
python run_all.py
```

程式會自動安裝缺少的套件，依序執行下面的驗證二與驗證一，把輸出和報告數字逐項比對，最後列出PASS／FAIL。驗證一需要作者的QUT-DV25資料：`data/processed/`中沒有時，程式會從Harvard Dataverse下載六個紀錄表（資料集3.0版），下載失敗時會列出手動下載步驟並略過驗證一。

**驗證一：重新訓練來源二的RF（表3）**

- 測試輸入：QUT-DV25資料集3.0版的六個紀錄表（[Harvard Dataverse](https://dataverse.harvard.edu/dataset.xhtml?persistentId=doi:10.7910/DVN/LBMXJY&version=3.0)，原始CSV格式），存成`data/processed/QUT-DV25_{Filetop,Install,Opensnoop,TCP,SysCall,Pattern}_Traces.csv`；切分檔`paper_rerun_20261225/author_rf_9612_split.csv`（訓練11,532筆、測試2,141筆）。
- 執行（CPU約1分鐘）：

```bash
python paper_rerun_20261225/retrain_author_rf_9612.py
```

- 預期輸出：

```
encoded features: 132,130  train rows: 11,532  test rows: 2,141
RF depth 16, 5% features: accuracy 96.12%  AUC 0.9935  TN 1054 FP 18 FN 65 TP 1004
RF depth 8, sqrt features: accuracy 86.03%  AUC 0.9661  TN 1052 FP 20 FN 279 TP 790
```

第一行是調整後的參數，即表3來源二的96.12%；第二行是照論文的參數。

**驗證二：重算測試集與真實新套件的混淆矩陣（表4、表5、表7，即影片中執行的指令）**

- 測試輸入：`recall_analysis_20261227/`中的兩個預測分數檔與兩個結果檔。
- 執行：

```bash
python video_20261229/eval/video_eval.py eval
```

- 預期輸出（節錄）：

```
-- test set (1,732 rows), from saved evaluation results --
RF test                   TN= 832 FP= 48 FN= 41 TP= 811 | Acc=0.9486 P=0.944 R=0.952 F1=0.948 FPR=0.0545
GB test                   TN= 847 FP= 33 FN= 46 TP= 806 | Acc=0.9544 P=0.961 R=0.946 F1=0.953 FPR=0.0375
-- 500 unseen real-world packages, recomputed from saved scores --
RF real-world 500         TN= 246 FP=  4 FN= 35 TP= 215 | Acc=0.9220 P=0.982 R=0.860 F1=0.917 FPR=0.0160
GB real-world 500         TN= 248 FP=  2 FN= 44 TP= 206 | Acc=0.9080 P=0.990 R=0.824 F1=0.900 FPR=0.0080
== Source 2 (author's frozen RF) on the same 500 packages ==
Author RF real-world 500  TN= 190 FP= 60 FN= 28 TP= 222 | Acc=0.8240 P=0.787 R=0.888 F1=0.835 FPR=0.2400
```

---

## 四、結果資料

| 檔案 | 內容 | 對應報告 |
|---|---|---|
| `paper_rerun_20261225/all_results.csv`（task＝T1_author_logs的列） | 來源二DT、SVM、GB的結果與RF的5折平均；RF測試集的96.12%由驗證一重算 | 表3、表4 |
| `recall_analysis_20261227/final_v1_models.json` | 來源三四個模型的結果 | 表3～表5、表7 |
| `recall_analysis_20261227/final_v1_extra.json` | 作者RF在500個套件上的結果、良性：惡意＝5：1的精確率 | 表5、表7、表8 |
| `recall_analysis_20261227/rw_pred_final_v1_random_forest.csv`、`rw_pred_final_v1_gradient_boosting.csv` | 500個真實新套件的預測分數 | 表5、表7 |
| `paper_rerun_20261225/six_traces.csv`（data＝author的列）、`recall_analysis_20261227/final_v1_tracers.csv` | 只用單一類特徵的結果（來源二、來源三） | 表6 |
| `docs/fig1_sandbox.png`、`docs/fig4_confusion.png` | 報告圖1、圖4 | 圖1、圖4 |

以上數字與技術報告、影片一致。`final_v1_extra.json`中DT的5：1結果用四捨五入後的門檻0.1852計算（0.843／0.755／0.796／93.6%），表8用原始門檻5/27（0.845／0.767／0.804／93.8%）；其他模型不受影響。

---

## 五、繳交版本

- Repository URL：https://github.com/liou0208/DySec-Reproduction
- 公開儲存庫，教師可直接存取。

本研究的程式撰寫、資料分析與報告初稿使用Anthropic的Claude協助，實驗設計、結果檢查與最終內容由作者確認。
