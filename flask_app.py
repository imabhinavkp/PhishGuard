from flask import Flask, render_template, request, session
from detector import analyze_url, is_valid_url

app = Flask(__name__)
app.secret_key = "phishguard-dev-key"

@app.route('/', methods=['GET', 'POST'])
def home():
    result = None
    error = None
    history = list(session.get('history', []))

    if request.method == 'POST':
        if request.form.get('action') == 'clear':
            history = []
            session['history'] = []
        else:
            url = request.form.get('url', '').strip()
            if not is_valid_url(url):
                error = "Please enter a valid website link (for example: https://example.com)."
            else:
                result = analyze_url(url)
                history.insert(0, {
                    "url": result["url"],
                    "risk": result["risk"],
                    "score": result["score"]
                })
                history = history[:5]
                session['history'] = history

    return render_template('index.html', result=result, error=error, history=history)

@app.route('/how-it-works')
def how_it_works():
    return render_template('how_it_works.html')