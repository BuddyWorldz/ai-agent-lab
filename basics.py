name = "Abdelrahman"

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