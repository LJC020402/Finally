import pandas as pd
import joblib
import os

# 读取待预测的 CSV
input_path = "data/test_attack.csv"  # ← 输入文件路径
output_path = "data/predicted_result.csv"

df = pd.read_csv(input_path)

# 响应建议生成函数
def generate_response_advice(row):
    if row["DestinationPort"] == 3389:
        return "可疑远程桌面流量，建议关闭 RDP 或加强身份验证"
    elif row["TCPFlags"] == 2 and row["Length"] < 100:
        return "SYN Flood 特征，建议启用防火墙或限制连接速率"
    elif row["Protocol"] == 17 and row["Length"] < 200:
        return "UDP Flood 小包流量，建议封禁异常端口或限速"
    elif row["Prediction"] == 1:
        return "异常流量但未匹配具体规则，建议进一步审查日志"
    else:
        return "正常流量"

# 特征预处理
required = ["SourcePort", "DestinationPort", "Protocol", "TCPFlags", "Length", "TimeDelta"]
if not all(col in df.columns for col in required):
    raise ValueError("缺少必要字段，请确保 CSV 文件包含：" + ", ".join(required))

df["ProtocolEncoded"] = pd.factorize(df["Protocol"])[0]
features = ["SourcePort", "DestinationPort", "ProtocolEncoded", "TCPFlags", "Length", "TimeDelta"]
X = df[features]

# 加载模型
model_path = "model/rf_model.pkl"
if not os.path.exists(model_path):
    raise FileNotFoundError(f"未找到模型文件: {model_path}")
model = joblib.load(model_path)

# 执行预测
df["Prediction"] = model.predict(X)
df["Result"] = df["Prediction"].map({0: "正常", 1: "异常"})

# 生成响应建议
df["ResponseAdvice"] = df.apply(generate_response_advice, axis=1)

# 保存完整结果
df.to_csv(output_path, index=False)
print(f"预测完成，已保存结果到: {output_path}")

# 分别保存异常与正常流量
anomalies = df[df["Prediction"] == 1]
normals = df[df["Prediction"] == 0]

anomalies.to_csv("data/anomaly_flows.csv", index=False)
normals.to_csv("data/normal_flows.csv", index=False)

print(f"异常流量已保存：data/anomaly_flows.csv（共 {len(anomalies)} 条）")
print(f"正常流量已保存：data/normal_flows.csv（共 {len(normals)} 条）")