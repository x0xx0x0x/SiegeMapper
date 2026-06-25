import streamlit as st

def t(en_str, es_str):
    return en_str if st.session_state.get("lang", "EN") == "EN" else es_str
