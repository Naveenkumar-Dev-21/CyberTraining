import streamlit as st
import re


def check_password(password):
	score = 0
	suggestion = []
	if len(password)>=8:
		score+=1
	else:
		suggestion.append("Use atleast 8 character")


	if re.search(r'[A-Z]',password):
		score+=1
	else:
		suggestion.append("Add Uppercase letters")

	if re.search(r'[a-z]',password):
		score+=1
	else:
		suggestion.append("Add Lowercase letters")

	if re.search(r'[0-9]',password):
		score+=1
	else:
		suggestion.append("Add Numbers")

	if re.search(r'[!@#$%^&*()?/.,;{}]',password):
		score+=1
	else:
		suggestion.append("Add Special Characters")

	return score,suggestion

st.title("Password Strength Checking")
st.write("Enter a Password:")

passwd = st.text_input('Enter You password')
if passwd:
	score,suggestion = check_password(passwd)
	st.progress(score/5)
	
	strength_msg = ["Password is very weak","Password is Weak","Password is moderate","password is strong","Password is very strong"]
	st.subheader(f"strength: {strength_msg[score-1]}")


	if suggestion:
		st.warning("Suggestions to improve Your password")
		for s in suggestion:
			st.write(f"{s}")
	else:
		st.success("Your password is strong!")
