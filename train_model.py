import pandas as pd
import joblib
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import LabelEncoder
import os

# 读取数据
df = pd.read_csv("data/flows_labeled.csv") 

# 编码协议字段
df["ProtocolEncoded"] = LabelEncoder().fit_transform(df["Protocol"])

# 特征与标签
features = ["SourcePort", "DestinationPort", "ProtocolEncoded", "TCPFlags", "Length", "TimeDelta"]
X = df[features]
y = df["Label"]

# 划分训练集/测试集
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 用不同数量的树训练并记录准确率
tree_nums = range(1, 300)
accuracies = []

for n in tree_nums:
    model = RandomForestClassifier(n_estimators=n, random_state=42)
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    accuracies.append(acc)

# 绘制曲线图
plt.figure(figsize=(10,6))
plt.plot(tree_nums, accuracies, label="Accuracy", linewidth=2)
plt.xlabel("Number of Trees (n_estimators)")
plt.ylabel("Accuracy")
plt.title("Random Forest Accuracy vs Number of Trees")
plt.grid(True, linestyle="--", alpha=0.7)
plt.legend()
plt.show()

# 训练模型
model = RandomForestClassifier(n_estimators=75, random_state=42)
model.fit(X_train, y_train)

# 评估性能
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)

print("模型训练完成")
print("测试准确率:", round(acc, 4))
print("详细报告:\n", classification_report(y_test, y_pred))

# 保存模型
output_path = "model/rf_model.pkl"
os.makedirs("model", exist_ok=True)
joblib.dump(model, output_path)
print(f"模型已保存到: {output_path}")