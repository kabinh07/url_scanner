import os
from dotenv import load_dotenv

load_dotenv()

URLS=os.getenv("URLS", "").split(",")