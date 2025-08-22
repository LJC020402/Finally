import streamlit as st
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import io
import os

# 页面配置
st.set_page_config(page_title="Network traffic prediction", layout="centered")
st.title("Network Traffic Anomaly Detection System")

# 响应建议生成函数
def generate_response_advice(row):
    if row["DestinationPort"] == 3389:
        return "Suspicious remote desktop traffic, it is recommended to turn off RDP or enhance authentication"
    elif row["TCPFlags"] == 2 and row["Length"] < 100:
        return "SYN Flood characteristics, it is recommended to enable firewall or limit connection rate"
    elif row["Protocol"] == 17 and row["Length"] < 200:
        return "UDP Flood small packet traffic, it is recommended to block abnormal ports or limit speed"
    elif row["Prediction"] == 1:
        return "Abnormal traffic but not matched with specific rules, it is recommended to further review the logs"

# 上传文件
uploaded_file = st.file_uploader("Upload CSV file", type=["csv"])

if uploaded_file:
    df = pd.read_csv(uploaded_file)

    # 检查必要列
    required_cols = ["SourceIP", "SourcePort", "DestinationPort", "Protocol", "TCPFlags", "Length", "TimeDelta"]
    if not all(col in df.columns for col in required_cols):
        st.error(f"缺少必要字段，必须包含：{', '.join(required_cols)}")
        st.stop()

    # 特征处理
    df["ProtocolEncoded"] = pd.factorize(df["Protocol"])[0]
    features = ["SourcePort", "DestinationPort", "ProtocolEncoded", "TCPFlags", "Length", "TimeDelta"]
    X = df[features]

    # 加载模型
    try:
        model = joblib.load("model/rf_model.pkl")
    except Exception as e:
        st.error(f"模型加载失败: {e}")
        st.stop()

    # 执行预测
    df["Prediction"] = model.predict(X)
    df["Result"] = df["Prediction"].map({0: "normal", 1: "abnormal"})

    # 默认空建议
    df["ResponseAdvice"] = ""

    # 仅对异常行生成建议
    ab_mask = df["Prediction"] == 1
    df.loc[ab_mask, "ResponseAdvice"] = df.loc[ab_mask].apply(generate_response_advice, axis=1)

    # 显示结果
    st.subheader("Preview of detection results")
    st.dataframe(df[["SourcePort", "DestinationPort", "Protocol", "Length", "Result", "ResponseAdvice"]].head(20))

    # 饼图可视化
    st.subheader("Normal / Abnormal Traffic Proportion")
    fig, ax = plt.subplots()
    labels = ["Normal", "Abnormal"]
    sizes = [sum(df["Prediction"] == 0), sum(df["Prediction"] == 1)]
    colors = ['green', 'red']
    wedges, texts, autotexts = ax.pie(sizes, labels=None, autopct="%1.1f%%", startangle=90, colors=colors)
    ax.axis("equal")
    ax.legend(wedges, labels, title="Category", loc="center left", bbox_to_anchor=(1, 0.5))
    st.pyplot(fig)

    # 异常流量来源地理位置地图
    st.subheader("Geographical location of abnormal traffic source")

    import os

    try:
        import geoip2.database
        import folium
        from streamlit_folium import st_folium
    except ImportError:
        st.error("缺少 geoip2 或 folium 库，请先安装：pip install geoip2 folium streamlit-folium")
        st.stop()

    GEOIP_PATH = "geoip/GeoLite2-City.mmdb"  # GeoLite2-City 数据库路径

    if not os.path.exists(GEOIP_PATH):
        st.warning("未找到地理库文件 GeoLite2-City.mmdb，跳过地图展示")
    else:
        reader = geoip2.database.Reader(GEOIP_PATH)

        # 初始化地图
        map_ = folium.Map(location=[20, 0], zoom_start=2)

        # 过滤出异常流量
        abnormal_df = df[df["Prediction"] == 1]

        # 遍历异常流量，逐个标注
        for _, row in abnormal_df.iterrows():
            ip = row["SourceIP"]
            try:
                loc = reader.city(ip)
                lat, lon = loc.location.latitude, loc.location.longitude
                if lat and lon:
                    folium.CircleMarker(
                        location=[lat, lon],
                        radius=5,
                        color="red",
                        fill=True,
                        fill_color="red",
                        popup=f"{ip} : {row['DestinationPort']}"
                    ).add_to(map_)
            except Exception:
                continue

        # 在 Streamlit 中渲染地图
        st_folium(map_, width=800, height=500)


    # 下载按钮
    st.subheader("Download result file")
    full_csv = df.to_csv(index=False).encode("utf-8")
    st.download_button("Download full result CSV", full_csv, "predicted_result.csv", "text/csv")

    # 拆分异常和正常流量
    anomalies = df[df["Prediction"] == 1]
    normals = df[df["Prediction"] == 0]

    anomaly_csv = anomalies.to_csv(index=False).encode("utf-8")
    normal_csv = normals.to_csv(index=False).encode("utf-8")

    st.download_button("Download abnormal traffic CSV", anomaly_csv, "anomaly_flows.csv", "text/csv")
    st.download_button("Download normal traffic CSV", normal_csv, "normal_flows.csv", "text/csv")