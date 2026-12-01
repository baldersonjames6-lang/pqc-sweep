import os

import pandas as pd
from sqlalchemy import create_engine

from crypto_utils import encrypt_pii


def run_daily_batch():
    # The taint originates here
    df = pd.DataFrame({'client_email': ['client@example.com']})
    
    # The PII variable flows into the imported function
    df['secure_email'] = df['client_email'].apply(encrypt_pii)

    # Mock database write: the DDL sink pqc-sweep must resolve to a real table
    engine = create_engine(os.environ.get('PIPELINE_DB_URL', 'sqlite:///pipeline.db'))
    df.to_sql('client_secure_vault', con=engine, if_exists='append')
    
    print("Batch processed.")
    return df

if __name__ == "__main__":
    run_daily_batch()
