import pandas as pd
import numpy as np

DROP_COLUMNS = {"timestamp","src_ip","dst_ip","source_ip","destination_ip","flow_id","id"}
def clean_traffic(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty: raise ValueError("The CSV contains no records")
    out = df.copy()
    out.columns = [str(c).strip().lower().replace(" ","_") for c in out.columns]
    out = out.loc[:, ~out.columns.duplicated()]
    out.replace([np.inf, -np.inf], np.nan, inplace=True)
    for col in out.columns:
        if col not in DROP_COLUMNS and out[col].dtype == "object":
            numeric = pd.to_numeric(out[col], errors="coerce")
            if numeric.notna().mean() > 0.8:
                out[col] = numeric
    return out.dropna(axis=0, how="all").fillna(0).reset_index(drop=True)
