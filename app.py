from flask import Flask, request, render_template, redirect, url_for, flash
import duo_client
from ldap3 import Server, Connection, ALL, Tls, NTLM, MODIFY_REPLACE, MODIFY_ADD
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
        with Connection(server, user=admin_user, password=admin_pass, authentication=NTLM, auto_bind=True) as conn:
            user_dn = f"CN={data['first_name']} {data['surname']},{AD_BASE_DN}"
            
            # Step 1: Create the User Object (Disabled initially)
            attrs = {
                'objectClass': ['top', 'person', 'organizationalPerson', 'user'],
                'givenName': data['first_name'], 
                'sn': data['surname'],
                'sAMAccountName': data['sam'], 
                'userPrincipalName': f"{data['sam']}@labrats.se",
                'mail': data['email'], 
                'userAccountControl': '514' # Disabled + Normal Account
            }
            
            if not conn.add(user_dn, attributes=attrs):
                return False, f"AD Error (Create User): {conn.result['description']}"

            # Step 2: Set the Password
            # AD requires UTF-16LE encoding with double quotes
            pass_bytes = f'"{data["user_pass"]}"'.encode('utf-16-le')
            if not conn.modify(user_dn, {'unicodePwd': [(MODIFY_REPLACE, [pass_bytes])]}):
                # If this fails, it's likely a Complexity Policy violation
                return False, f"AD Error (Password): {conn.result['description']}. Check complexity requirements."

            # Step 3: Set pwdLastSet to -1 
            # This prevents the 'User must change password at next logon' requirement
            if not conn.modify(user_dn, {'pwdLastSet': [(MODIFY_REPLACE, ['-1'])]}):
                return False, f"AD Error (pwdLastSet): {conn.result['description']}"

            # Step 4: Enable the Account (Change 514 to 512)
            if not conn.modify(user_dn, {'userAccountControl': [(MODIFY_REPLACE, ['512'])]}):
                return False, f"AD Error (Enable): {conn.result['description']}"
            # ... inside your try block, after Step 4 ...

           
            # Step 5: Add User to the CiscoSEs Group
            # Constructed exactly as seen in Attribute Editor
            group_dn = f"CN=CiscoSEs,{AD_BASE_DN}"
            
            # Using MODIFY_ADD on the 'member' attribute
            # We use the user_dn we created in Step 1
            if not conn.modify(group_dn, {'member': [(MODIFY_ADD, [user_dn])]}):
                # If it still fails, we check the exact result
                return False, f"AD Error (Group Membership): {conn.result['description']}. DN attempted: {group_dn}"
        # Step 6: Duo Operations (Only happens if all AD steps pass)
        admin_api = duo_client.Admin(ikey=DUO_IKEY, skey=DUO_SKEY, host=DUO_HOST)
        admin_api.enroll_user(username=data['sam'], email=data['email'], valid_secs=86400)
        
        return True, "Success"
        
    except Exception as e:
        return False, f"System Exception: {str(e)}"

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