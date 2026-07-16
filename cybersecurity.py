import streamlit as st
import pandas as pd
import plotly.express as px
import re
import sqlite3
import hashlib
from fpdf import FPDF

# ======================================================
#                PAGE CONFIG
# ======================================================
st.set_page_config(page_title=" Cybersecurity Log Analysis Dashboard",
                   layout="wide")

# ======================================================
#    DATABASE SETUP (SQLite for login/signup)
# ======================================================
conn = sqlite3.connect("users.db")
cursor = conn.cursor()
cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL
    )
''')
conn.commit()

# ====================== PASSWORD HASHING ======================
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password, hashed):
    return hash_password(password) == hashed

# ======================================================
#         LOGIN & SIGNUP FUNCTIONS
# ======================================================
def signup(username, password):
    try:
        hashed = hash_password(password)
        cursor.execute("INSERT INTO users VALUES (?, ?)", (username, hashed))
        conn.commit()
        return True
    except:
        return False

def login(username, password):
    cursor.execute("SELECT password FROM users WHERE username = ?", (username,))
    data = cursor.fetchone()
    if data and verify_password(password, data[0]):
        return True
    return False


# ======================================================
#             STREAMLIT LOGIN UI
# ======================================================
def login_signup_screen():
    st.markdown("""
        <h1 style='text-align:center;color:#E74C3C;'>🔐 Cybersecurity Login</h1>
    """, unsafe_allow_html=True)

    tab1, tab2 = st.tabs(["🔑 Login", "📝 Sign Up"])

    # ------------- LOGIN ---------------
    with tab1:
        st.subheader("🔑 Login to Account")
        username = st.text_input("Username", key="login_user")
        password = st.text_input("Password", type="password", key="login_pass")

        if st.button("Login"):
            if login(username, password):
                st.success("Login Successful! 🎉")
                st.session_state.logged_in = True
                st.session_state.user = username
                st.rerun()
            else:
                st.error("Invalid username or password ❌")

    # ------------- SIGNUP ---------------
    with tab2:
        st.subheader("📝 Create New Account")
        new_user = st.text_input("Choose Username", key="new_user")
        new_pass = st.text_input("Choose Password", type="password", key="new_pass")

        if st.button("Sign Up"):
            if signup(new_user, new_pass):
                st.success("Account Created Successfully! 🎉 Now login.")
            else:
                st.error("Username already exists. Try another.")


# ======================================================
#                       ORIGINAL APP (LogVista)
# ======================================================
# ----------- Custom Styling --------------
st.markdown("""
    <style>
    .stApp {
        background-size: 350px;
        background-repeat: no-repeat;
        background-position: center;
    }
    .title {
        font-size:50px !important;
        color:#E74C3C;
        text-align:center;
        font-weight:bold;
    }
    .subtitle {
        font-size:22px !important;
        color:#3498DB;
        text-align:center;
    }
    </style>
""", unsafe_allow_html=True)


# ================== PARSE LOG FUNCTION ==================
def parse_log_data(log_lines):
    log_entries = []
    for line in log_lines:
        ssh_login_success = re.search(r'Accepted .* for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)
        ssh_login_failure = re.search(r'error: PAM: Authentication failed for (.*?) from (\d+\.\d+\.\d+\.\d+)', line)

        if ssh_login_success:
            username, ip = ssh_login_success.group(1), ssh_login_success.group(2)
            log_entries.append({'timestamp': line[:15], 'username': username, 'ip_address': ip, 'status': 'success'})
        elif ssh_login_failure:
            username, ip = ssh_login_failure.group(1), ssh_login_failure.group(2)
            log_entries.append({'timestamp': line[:15], 'username': username, 'ip_address': ip, 'status': 'failed'})

    return pd.DataFrame(log_entries)

# ================== PDF EXPORT ==================
def df_to_pdf(df, filename):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Arial", size=12)

    col_width = pdf.w / (len(df.columns) + 1)
    for col in df.columns:
        pdf.cell(col_width, 10, col, border=1)
    pdf.ln()

    for i in range(len(df)):
        for col in df.columns:
            pdf.cell(col_width, 10, str(df.iloc[i][col]), border=1)
        pdf.ln()

    pdf.output(filename)


# ======================================================
#                   MAIN APPLICATION
# ======================================================
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

if not st.session_state.logged_in:
    login_signup_screen()

else:
    st.sidebar.success(f"Welcome, {st.session_state.user} 👋")
    if st.sidebar.button("Logout"):
        st.session_state.logged_in = False
        st.rerun()

    # ------------- ORIGINAL DASHBOARD UI --------------
    st.markdown('<p class="title">🔍 Cybersecurity Log Analysis Dashboard</p>',
                unsafe_allow_html=True)
    st.markdown('<p class="subtitle">Smart Insights for Secure Infrastructure</p>',
                unsafe_allow_html=True)

    uploaded_file = st.file_uploader("📂 Upload your syslog file", type=["log", "txt"])

    if uploaded_file:
        log_lines = uploaded_file.read().decode("utf-8").splitlines()
        df = parse_log_data(log_lines)

        tabs = st.tabs(["📊 Data View", "⚙️ User Controls", "📈 Visualizations",
                        "🌍 IP Analysis", "📌 Insights", "ℹ️ About LogVista"])

        # --- TAB 1: DATA VIEW ---
        with tabs[0]:
            st.subheader("📊 Filtered Log Data")
            status_filter = st.selectbox("📌 Select Status", ['All', 'Success', 'Failed'])

            if status_filter == 'Success':
                filtered_data = df[df['status'] == 'success']
            elif status_filter == 'Failed':
                filtered_data = df[df['status'] == 'failed']
            else:
                filtered_data = df

            st.dataframe(filtered_data)

            csv = filtered_data.to_csv(index=False)
            st.download_button("⬇️ Download CSV", csv, "filtered.csv", "text/csv")

            pdf_file = "filtered_data.pdf"
            df_to_pdf(filtered_data, pdf_file)
            with open(pdf_file, "rb") as f:
                st.download_button("⬇️ Download PDF", f, file_name="filtered_data.pdf")

        # --- TAB 2: USER CONTROLS ---
        with tabs[1]:

            st.subheader("⚙️ User Controls")

            theme = st.radio("🎨 Select Theme", ["Light", "Dark"])

            if theme == "Dark":

                st.markdown("<style>body{background-color:black;color:black;}</style>",

                            unsafe_allow_html=True)

        # --- TAB 3: VISUALIZATIONS ---
        with tabs[2]:
            st.subheader("📈 Visualization Charts")

            fail = df[df['status'] == 'failed']
            fail_count = fail.groupby('ip_address').size().reset_index(name='failed_count')
            fig_fail = px.bar(fail_count, x='ip_address', y='failed_count',
                              title='❌ Failed Logins per IP Address')
            st.plotly_chart(fig_fail, use_container_width=True)

            status_count = df['status'].value_counts().reset_index()
            status_count.columns = ['Status', 'Count']
            fig_pie = px.pie(status_count, names='Status', values='Count',
                             title='Success vs Failure Distribution')
            st.plotly_chart(fig_pie, use_container_width=True)

             # Time-based line chart
            df['timestamp'] = pd.to_datetime(df['timestamp'], format='%b %d %H:%M:%S', errors='coerce')
            time_series = df.groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
            time_series['status'] = 'Total Attempts'
            success_series = df[df['status'] == 'success'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
            success_series['status'] = 'Success'
            failure_series = df[df['status'] == 'failed'].groupby(df['timestamp'].dt.floor('H')).size().reset_index(name='count')
            failure_series['status'] = 'Failure'
            combined_series = pd.concat([success_series, failure_series, time_series], ignore_index=True)
            fig_time = px.line(combined_series, x='timestamp', y='count', color='status',
                           title='⏳ SSH Login Attempts Over Time', markers=True)
            st.plotly_chart(fig_time)

            

        # --- TAB 4: IP Analysis ---
        with tabs[3]:
            st.subheader("🌍 IP Address Analysis")

            if not df.empty:
                ip_analysis = df.groupby(['ip_address', 'status']).size().reset_index(name='count')
                st.dataframe(ip_analysis)

            # 🔍 User Count Based Check (Auto Run - No Button)
            st.markdown("### 🔎 Check Attempts by Count")
            count_input = st.number_input("Enter Attempt Count", min_value=1, step=1, key="count_ip_tab")

            if count_input:   # Jaise hi number daale → output aa jaayega
                failed_results = ip_analysis[(ip_analysis['status'] == 'failed') & (ip_analysis['count'] == count_input)]
                success_results = ip_analysis[(ip_analysis['status'] == 'success') & (ip_analysis['count'] == count_input)]

                if not failed_results.empty:
                    st.error(f"❌ Found {len(failed_results)} IP/User(s) with exactly {count_input} FAILED attempts")
                    st.dataframe(failed_results)
                    
                if not success_results.empty:
                    st.success(f"✅ Found {len(success_results)} IP/User(s) with exactly {count_input} SUCCESS attempts")
                    st.dataframe(success_results)

                if failed_results.empty and success_results.empty:
                    st.warning(f"⚠️ No users/IPs found with exactly {count_input} attempts")

            # ⚠️ Automatic Anomaly Detection
            anomalies_fail = ip_analysis[(ip_analysis['status'] == 'failed') & (ip_analysis['count'] > 2)]
            if not anomalies_fail.empty:
                st.warning("⚠️ Anomalous IP Addresses (High Failed Attempts):")
                st.dataframe(anomalies_fail)

            anomalies_success = ip_analysis[(ip_analysis['status'] == 'success') & (ip_analysis['count'] > 2)]
            if not anomalies_success.empty:
                st.warning("⚠️ Anomalous IP Addresses (High Success Attempts):")
                st.dataframe(anomalies_success)
            else:
                st.info("📂 Please upload a syslog file to enable IP Analysis.")
         
        

             

        # --- TAB 5: INSIGHTS ---
        with tabs[4]:
            st.subheader("📌 Key Insights")
            c1, c2, c3 = st.columns(3)
            c1.metric("Total Logs", len(df))
            c2.metric("Success Logins", df['status'].value_counts().get('success', 0))
            c3.metric("Failed Logins", df['status'].value_counts().get('failed', 0))

            c4, c5 = st.columns(2)
            c4.metric("Unique Users", df['username'].nunique())
            c5.metric("Unique IPs", df['ip_address'].nunique())

        # --- TAB 6: About LogVista ---
        with tabs[5]:
         st.subheader("ℹ️ About LogVista")
         st.markdown("""
         ### 🔍 What is LogVista?
         LogVista is a powerful and user-friendly cybersecurity tool designed to analyze SSH log files in real time.

         ### 🚀 Key Features
        - Detect failed & successful login attempts  
        - Find suspicious IP addresses  
        - Visual charts and insights  
        - Export reports (PDF/CSV)  
        - Clean and modern interface  

        ### 🎯 Purpose
        LogVista helps system administrators:
        - Identify brute force attacks  
        - Track user login behavior  
        - Detect abnormal login patterns  
        - Make informed security decisions  
        """)


    else:
        st.info("📂 Please upload a syslog file to analyze.")
