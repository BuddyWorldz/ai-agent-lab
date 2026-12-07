name = "Abdelrahman"
import os
from dotenv import load_dotenv
from google import genai

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
def score_email(email_text):
    red_flags = ["urgent", "password", "suspended", "wire", "warning", "emergency"]
    score = 0
    for word in red_flags:
        if word in email_text:
            print("Flagged word: ", word)
            score = score + 1
    if score >= 2:
        print("Warning! Highly Risky! Likely Phishing!")
    elif score == 1:
        print("Suspicious! Proceed with caution!")
    else:
        print("Looks to be safe!")
    return score
email = input("Paste an email: ").lower()
finalscore = score_email(email)
print("total redflags: ", finalscore)
if finalscore >= 1:
    print("Sending to Gemini for deeper analysis...")
    response = client.models.generate_content(
        model="gemini-3.8-flash",
        contents=f"Analyze this email for phishing in 2 sentences: {email}"
    )
    print(response.text)