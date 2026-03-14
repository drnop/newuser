from flask import Flask, request, render_template, redirect, url_for, flash
import duo_client
from ldap3 import Server, Connection, ALL, Tls, NTLM, MODIFY_REPLACE
import ssl
import os

app = Flask(__name__)

# Duo Credentials
DUO_IKEY = os.environ.get('DUO_IKEY')
DUO_SKEY = os.environ.get('DUO_SKEY')
DUO_HOST = os.environ.get('DUO_HOST')

# AD Credentials
AD_SERVER = os.environ.get('AD_SERVER')
AD_BASE_DN = os.environ.get('AD_BASE_DN')

# Flask Secret (for flashing messages/sessions)
app.secret_key = os.environ.get('FLASK_SECRET', 'dev-key-only')



def perform_provisioning(admin_user, admin_pass, data):
    tls_settings = Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1_2)
    server = Server(AD_SERVER, use_ssl=True, tls=tls_settings, get_info=ALL)
    
    try:
        # Step 1: AD Operations
        with Connection(server, user=admin_user, password=admin_pass, authentication=NTLM, auto_bind=True) as conn:
            user_dn = f"CN={data['first_name']} {data['surname']},{AD_BASE_DN}"
            
            attrs = {
                'objectClass': ['top', 'person', 'organizationalPerson', 'user'],
                'givenName': data['first_name'], 'sn': data['surname'],
                'sAMAccountName': data['sam'], 'userPrincipalName': f"{data['sam']}@labrats.se",
                'mail': data['email'], 'userAccountControl': '514'
            }
            
            if not conn.add(user_dn, attributes=attrs):
                return False, f"AD Error: {conn.result['description']}"

            pass_bytes = f'"{data["user_pass"]}"'.encode('utf-16-le')
            conn.modify(user_dn, {'unicodePwd': [(MODIFY_REPLACE, [pass_bytes])]})
            conn.modify(user_dn, {'userAccountControl': [(MODIFY_REPLACE, ['512'])]})

        # Step 2: Duo Operations
        admin_api = duo_client.Admin(ikey=DUO_IKEY, skey=DUO_SKEY, host=DUO_HOST)
        admin_api.enroll_user(username=data['sam'], email=data['email'], valid_secs=86400)
        
        return True, "Success"
    except Exception as e:
        return False, f"Connection Failed: {str(e)}"

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        admin_user = request.form['admin_user']
        admin_pass = request.form['admin_pass']
        
        # Collect user data from form
        data = {
            'first_name': request.form['first_name'],
            'surname': request.form['surname'],
            'sam': request.form['sam'],
            'email': request.form['email'],
            'user_pass': request.form['user_pass']
        }

        success, message = perform_provisioning(admin_user, admin_pass, data)
        
        if success:
            flash(f"Successfully provisioned {data['sam']}!", "success")
        else:
            flash(message, "error")
            
        return redirect(url_for('index'))

    return render_template('enroll.html')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)