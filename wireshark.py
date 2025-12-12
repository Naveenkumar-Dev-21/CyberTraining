import streamlit as st
from scapy.all import IP,TCP,UDP,rdpcap
import tempfile
import pandas as pd
from collections import Counter,defaultdict

st.set_page_config(page_title="Wireshark File Analyzer", layout="wide")
st.title("Wireshark File Analyzer")
st.write("Upload the PCAP file for analysis:(.pcap/.pacpng)")

uplaod_file = st.file_uploader("Choose a PCAP file", type=["pcap","pcapng"])

def analyze_pcap(file):
    packets = rdpcap(file)
    protocol_count = Counter()
    ip_count = Counter()
    port_count = Counter()
    packet_details = []
    for packet in packets:
        protocol_count[packet.name] += 1
        if IP in packet:
            ip_count[packet[IP].src] += 1
            ip_count[packet[IP].dst] += 1
        if TCP in packet:
            port_count[packet[TCP].sport] += 1
            port_count[packet[TCP].dport] += 1
        elif UDP in packet:
            port_count[packet[UDP].sport] += 1
            port_count[packet[UDP].dport] += 1
        packet_details.append({
            "Source IP": packet[IP].src if IP in packet else "N/A",
            "Destination IP": packet[IP].dst if IP in packet else "N/A",
            "Protocol": packet.name,
            "Source Port": packet[TCP].sport if TCP in packet else (packet[UDP].sport if UDP in packet else "N/A"),
            "Destination Port": packet[TCP].dport if TCP in packet else (packet[UDP].dport if UDP in packet else "N/A"),
        })
    protocol_df = pd.DataFrame(protocol_count.items(), columns=["Protocol", "Count"])   
                      

status_text = st.empty()    
st.write("Click on Analyze Button to start Analyzing the uploaded PCAP file")
if st.button("Analyze"):
    if uplaod_file is not None:
        status_text.text("Analyzing the PCAP file, please wait...")
        with tempfile.NamedTemporaryFile(delete=False) as temp_file:
            temp_file.write(uplaod_file.read())
            temp_file_path = temp_file.name
        try:
            df = analyze_pcap(temp_file_path)
            st.success("Analysis Complete!")
            st.dataframe(df)
            csv = df.to_csv(index=False).encode('utf-8')
            st.download_button(
                label="Download data as CSV",
                data=csv,
                file_name='pcap_analysis.csv',
                mime='text/csv',
            )
        except Exception as e:
            st.error(f"Error analyzing PCAP file: {e}")
        finally:
            status_text.text("")
    else:
        st.info("Please upload a PCAP file to analyze.")
