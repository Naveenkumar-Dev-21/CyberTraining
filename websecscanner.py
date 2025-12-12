import streamlit as st
import requests
from bs4 import BeautifulSoup
import re

def detect_sql_injection(input_str):
    """
    Simple SQL injection detection function.
    Checks for common SQL injection patterns in the input string.
    """
    # Common SQL injection patterns
    patterns = [
        r"(\bor\b\s+\d+\s*=\s*\d+)",  # or 1=1
        r"(\band\b\s+\d+\s*=\s*\d+)",  # and 1=1
        r"(\;|\-\-|\#)",  # SQL comments
        r"(\bunion\b\s+\bselect\b)",  # union select
        r"(\bdrop\b\s+\btable\b)",  # drop table
        r"(\bscript\b)",  # script tag (sometimes combined)
        r"(\'|\").*(\bor\b|\band\b).*(\'|\").*(\-\-|\#|\;)",  # quoted with operators and comments
    ]
    input_lower = input_str.lower()
    for pattern in patterns:
        if re.search(pattern, input_lower, re.IGNORECASE):
            return True
    return False


def check_url(inpu):
    if input.startswith("https://"):
        return "Https Enabled"
    else:
        return "Https Not Enabled"
    

common_path = [
    "/admin",
    "/login",
    "/wp-admin",
    "/config",
    "/.env",
    "/.git",
    "/backup",
    "/db_backup",
    "/test",
]

def scan_diretory(input):
    found_paths = []
    for path in common_path:
        full_url = input + path
        try:
            response = requests.get(full_url, timeout=3)
            if response.status_code == 200:
                found_paths.append(full_url)
        except:
            pass
    return found_paths if found_paths else "No common directories found." 


st.title("Web Security Scanner")
st.write("Enter a URL to scan for common web security issues.")

url = st.text_input("URL:", placeholder="e.g., https://example.com")

st.write("### SQL Injection Detection")
sql_input = st.text_input("Test string for SQL injection:", placeholder="e.g., ' or 1=1 --")

if sql_input:
    if detect_sql_injection(sql_input):
        st.error("Potential SQL injection detected!")
    else:
        st.success("No SQL injection patterns found.")


if st.button("Scan Webiste"):
    if not url:
        st.error("Please enter a valid URL.")
    else:
        st.markdown("## Scan Results")

        st.subheader("SQL test")
        sql_results = 