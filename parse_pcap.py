import subprocess
import pandas as pd

# 设置 tshark 路径
TSHARK_PATH = r"D:/Software/WireShark/tshark.exe"

pcap_path = "C:/Users/13039/Desktop/Postgraduate/Finally/data/attack2.pcap"

def parse_pcap(pcap_path):
    """
    使用 tshark 解析 .pcap 文件
    """
    tshark_cmd = [
        TSHARK_PATH,
        "-r", pcap_path,
        "-T", "fields",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "_ws.col.Protocol",
        "-e", "tcp.flags",
        "-e", "frame.len",
        "-e", "frame.time_delta",
        "-Y", "ip"
    ]

    try:
        result = subprocess.run(tshark_cmd, capture_output=True, text=True, check=True)
        lines = result.stdout.strip().split('\n')
    except subprocess.CalledProcessError as e:
        print(f"tshark 执行失败：{e.stderr}")
        return pd.DataFrame()

    records = []
    for line in lines:
        fields = line.split('\t')
        if len(fields) == 8 or len(fields) == 9:
            try:
                src, dst, sport, dport, proto, flags, length, delta = fields[:8]

                records.append({
                    "SourceIP": src,
                    "DestinationIP": dst,
                    "SourcePort": int(sport) if sport else 0,
                    "DestinationPort": int(dport) if dport else 0,
                    "Protocol": proto,
                    "TCPFlags": int(flags, 16) if flags else 0,
                    "Length": int(length),
                    "TimeDelta": float(delta) if delta else 0.0
                })
            except Exception:
                continue

    return pd.DataFrame(records)
if __name__ == "__main__":
    df = parse_pcap(pcap_path)

    if df.empty:
        print("没有提取到数据，请检查 .pcap 是否有效或包含 IP 流量")
    else:
        print(df.head())  # 展示前几行
        df.to_csv("data/attack2.csv", index=False)
        print("提取成功，已保存为 attack2.csv")