import streamlit as st
import requests
import time

API_KEY = "0e81bd0fe96c6febcffa44de4ebc3974c5487effa4c0ad6d2c7a91150e6323b5"

VT_API_URL = "https://www.virustotal.com/api/v3/urls"


def scan_url(url):
    headers = {"x-apikey": API_KEY}
    data = {"url": url}
    try:
        response = requests.post(VT_API_URL, headers=headers, data=data)
        response.raise_for_status()
        scan_data = response.json()
        scan_id = scan_data["data"]["id"]
        # Poll for analysis completion
        for _ in range(30):  # Wait up to 30 seconds
            report_url = f"https://www.virustotal.com/api/v3/analyses/{scan_id}"
            report_response = requests.get(report_url, headers=headers)
            if report_response.status_code == 200:
                report = report_response.json()
                if report["data"]["attributes"]["status"] == "completed":
                    return report
            time.sleep(1)
    except requests.RequestException as e:
        st.error(f"API Error: {e}")
    return None


st.title("Phishing App")

st.write("Enter the Malware URL:")

url_input = st.text_input("Enter the Website URL:")

if st.button("Scan This"):
    if url_input:
        st.info("Scanning URL Please wait...!")
        report = scan_url(url_input)
        if report:
            stats = report["data"]["attributes"]["stats"]
            positives = stats["malicious"]
            total = stats["malicious"] + stats["harmless"] + stats["suspicious"] + stats["undetected"]
            st.success(f"Scan Completed: {positives} / {total} detections")
            if positives > 0:
                st.warning("This URL is Malicious")
            else:
                st.success("This URL is Safe")
            with st.expander("View Full Report"):
                st.json(report)
        else:
            st.error("Failed to scan URL. Please check your API key or try again later.")
    else:
        st.info("Please Enter the URL")