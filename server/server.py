from flask import Flask

app = Flask(__name__)

def hello():
    return "Secure bank is running!"

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5000,
            ssl_context=('certs/server.crt', 'certs/server.key'))
    