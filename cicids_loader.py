import pandas as pd
import os
import glob

# Map raw labels to clean category names
LABEL_MAP = {
    'BENIGN': 'BENIGN',
    'DDoS': 'DDoS',
    'PortScan': 'PortScan',
    'DoS Hulk': 'DoS',
    'DoS GoldenEye': 'DoS',
    'DoS slowloris': 'DoS',
    'DoS Slowhttptest': 'DoS',
    'Heartbleed': 'DoS',
    'FTP-Patator': 'BruteForce',
    'SSH-Patator': 'BruteForce',
    'Brute Force': 'BruteForce',
    'Web Attack \x96 Brute Force': 'WebAttack',
    'Web Attack \x96 XSS': 'WebAttack',
    'Web Attack \x96 Sql Injection': 'WebAttack',
    'Web Attack – Brute Force': 'WebAttack',
    'Web Attack – XSS': 'WebAttack',
    'Web Attack – Sql Injection': 'WebAttack',
    'Infiltration': 'Infiltration',
    'Bot': 'Bot',
}

FEATURES = [
    "flow_duration", "fwd_packets", "bwd_packets",
    "flow_bytes_per_sec", "flow_pkts_per_sec",
    "syn_flag", "fin_flag", "psh_flag",
    "fwd_iat_mean", "pkt_length_mean"
]

def load_cicids(data_folder="data", samples_per_class=1000):
    """
    Load all CICIDS2017 CSV files from data folder.
    Returns balanced sample across all attack classes.
    """
    all_dfs = []

    # Load all CSVs in the data folder
    csv_files = glob.glob(os.path.join(data_folder, "*.csv"))

    if not csv_files:
        # Fallback to the default 'data' folder ONLY if the caller didn't
        # explicitly request a different folder — otherwise a nonexistent
        # custom folder would silently fall back to loading unrelated data.
        if data_folder == "data":
            csv_files = glob.glob("data.csv") + glob.glob("data/*.csv")

    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in '{data_folder}' folder")

    print(f"Found {len(csv_files)} CSV file(s):")
    for f in csv_files:
        print(f"  {os.path.basename(f)}")

    for filepath in csv_files:
        try:
            df = pd.read_csv(filepath, low_memory=False)
            df.columns = df.columns.str.strip()
            all_dfs.append(df)
        except Exception as e:
            print(f"  Warning: could not load {filepath}: {e}")

    if not all_dfs:
        raise ValueError("No data loaded")

    # Combine all files
    df_full = pd.concat(all_dfs, ignore_index=True)
    df_full.columns = df_full.columns.str.strip()
    df_full = df_full.replace([float('inf'), float('-inf')], 0)
    df_full = df_full.fillna(0)

    # Normalize labels
    df_full['Label'] = df_full['Label'].str.strip()
    df_full['Label'] = df_full['Label'].map(
        lambda x: LABEL_MAP.get(x, 'Other')
    )

    # Show class distribution
    print("\nClass distribution in dataset:")
    print(df_full['Label'].value_counts())

    # Sample equally from each class
    classes = df_full['Label'].unique()
    sampled = []

    for cls in classes:
        cls_df = df_full[df_full['Label'] == cls]
        n = min(len(cls_df), samples_per_class)
        sampled.append(cls_df.sample(n=n, random_state=42))

    df = pd.concat(sampled).sample(frac=1, random_state=42).reset_index(drop=True)

    print(f"\nLoaded {len(df)} balanced samples across {len(classes)} classes")

    # Convert to log dicts
    logs = []
    for _, row in df.iterrows():
        label = row['Label']
        logs.append({
            "dst_port":           int(row.get('Destination Port', 0)),
            "flow_duration":      float(row.get('Flow Duration', 0)),
            "fwd_packets":        int(row.get('Total Fwd Packets', 0)),
            "bwd_packets":        int(row.get('Total Backward Packets', 0)),
            "flow_bytes_per_sec": float(row.get('Flow Bytes/s', 0)),
            "flow_pkts_per_sec":  float(row.get('Flow Packets/s', 0)),
            "syn_flag":           int(row.get('SYN Flag Count', 0)),
            "fin_flag":           int(row.get('FIN Flag Count', 0)),
            "psh_flag":           int(row.get('Fwd PSH Flags', 0)),
            "fwd_iat_mean":       float(row.get('Fwd IAT Mean', 0)),
            "pkt_length_mean":    float(row.get('Packet Length Mean', 0)),
            "ground_truth":       label,
            "is_attack":          0 if label == 'BENIGN' else 1,
            "attack_class":       label
        })

    return logs