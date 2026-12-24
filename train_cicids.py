"""Train and test on CICIDS2017 flow CSVs (the MachineLearningCSV files) placed in data/."""
import argparse, os, zipfile
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

def load(folder, frac):
    """Reads MachineLearningCSV.zip from the data folder, one day-file at a time."""
    frames = []
    with zipfile.ZipFile(os.path.join(folder, "MachineLearningCSV.zip")) as z:
        for name in sorted(n for n in z.namelist() if n.endswith(".csv")):
            print("Reading", os.path.basename(name), flush=True)
            with z.open(name) as f:
                df = pd.read_csv(f, encoding="latin-1", low_memory=False)
            df.columns = df.columns.str.strip()
            df = df.replace([np.inf, -np.inf], np.nan).dropna().sample(frac=frac, random_state=42)
            df = df.drop(columns=["Destination Port"])  # stops memorising attacked ports
            num = df.columns.drop("Label")
            df[num] = df[num].astype("float32")
            df["Day"] = os.path.basename(name).split("-")[0]
            frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    return df.drop_duplicates(subset=df.columns.drop("Day")).reset_index(drop=True)

def evaluate(title, Xtr, ytr, Xte, yte, lte):
    print("Training:", title, flush=True)
    forest = RandomForestClassifier(n_estimators=50, max_depth=20, n_jobs=-1,
                                    class_weight="balanced", random_state=42).fit(Xtr, ytr)
    iso = IsolationForest(contamination=0.05, random_state=42, n_jobs=-1).fit(Xtr[ytr == 0])
    report = [f"\n## {title}", f"Train rows: {len(Xtr)}, test rows: {len(Xte)}"]
    for name, pred in {"Random Forest (supervised)": forest.predict(Xte),
                       "Isolation Forest (benign-only training)": (iso.predict(Xte) == -1).astype(int)}.items():
        text = classification_report(yte, pred, labels=[0, 1], target_names=["benign", "attack"],
                                     digits=3, zero_division=0)
        per = pd.Series(pred, index=lte.index).groupby(lte).agg(["mean", "size"])
        per = per.drop("BENIGN", errors="ignore").rename(columns={"mean": "detected", "size": "test_rows"})
        report += [f"\n### {name}\n```\n{text}```", "```\n" + per.round(3).to_string() + "\n```"]
    return report, forest

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data")
    p.add_argument("--frac", type=float, default=0.2, help="share of rows to use (saves RAM)")
    args = p.parse_args()

    df = load(args.data, args.frac)
    day, labels = df.pop("Day"), df.pop("Label").astype(str).str.replace("ï¿½", "-")
    X, attack = df, (labels != "BENIGN").astype(int)

    Xtr, Xte, ytr, yte, _, lte = train_test_split(
        X, attack, labels, test_size=0.3, random_state=42, stratify=attack)
    report = [f"# CICIDS2017 results ({args.frac:.0%} sample, duplicates removed)"]
    part, forest = evaluate("Random 70/30 split", Xtr, ytr, Xte, yte, lte)
    report += part
    joblib.dump({"model": forest, "features": list(X.columns)}, "cicids_model.joblib", compress=3)

    fri = day == "Friday"
    report += evaluate("Unseen day: train Monday-Thursday, test Friday",
                       X[~fri], attack[~fri], X[fri], attack[fri], labels[fri])[0]

    out = "\n".join(report)
    print(out)
    with open("results.md", "w", encoding="utf-8") as f:
        f.write(out)

if __name__ == "__main__":
    main()
