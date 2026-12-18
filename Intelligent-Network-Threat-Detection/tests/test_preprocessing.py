import pandas as pd
from preprocessing import clean_traffic
def test_normalizes_columns_and_missing_values():
    df=clean_traffic(pd.DataFrame({"Src Bytes":[10,None],"Duration":[1,2]}))
    assert "src_bytes" in df.columns
    assert df.isna().sum().sum()==0
