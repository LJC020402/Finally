import pandas as pd
from sklearn.ensemble import IsolationForest

# 三个输入文件
file_paths = [
    "data/normal.csv",  # 正常为主
    "data/attack1.csv",  # 异常为主
    "data/attack2.csv"   # 异常为主
]

# 关键特征
features = ["SourcePort", "DestinationPort", "TCPFlags", "Length", "TimeDelta"]

dfs = []

for idx, path in enumerate(file_paths):
    df = pd.read_csv(path)

    # 保留关键特征列
    df = df[["SourceIP", "DestinationIP", "SourcePort", "DestinationPort",
             "Protocol", "TCPFlags", "Length", "TimeDelta"]].copy()

    # 设置初始标签
    if idx == 0:
        df["Label"] = 0  # 正常
        contamination = 0.05   # 约5%异常
    else:
        df["Label"] = 1  # 异常
        contamination = 0.09   # 约9%正常

    # Isolation Forest 微调
    X = df[features]
    iso = IsolationForest(contamination=contamination, random_state=42)
    preds = iso.fit_predict(X)

    if idx == 0:
        # 正常集：离群点标记为异常
        df.loc[preds == -1, "Label"] = 1
    else:
        # 异常集：离群点标记为正常
        df.loc[preds == -1, "Label"] = 0

    dfs.append(df)

# 合并三个文件
final_df = pd.concat(dfs, ignore_index=True)

# 保存结果
output_path = "data/flows_labeled.csv"
final_df.to_csv(output_path, index=False)

print(f"已生成带标签的数据文件: {output_path}")
print(final_df["Label"].value_counts())