from argon2 import PasswordHasher
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import readchar
import json
import os
import platform
import PySimpleGUI as sg
import pyperclip
import random

passwordHasher = PasswordHasher()

MASTER_FILE = "master_password.txt"
VAULT_FILE = "vault.bin"
VAULT_SALT_FILE = "vault_kdf_salt.bin"
VAULT_NONCE_FILE = "vault_nonce.bin"

sg.theme('NeonBlue1')

# One-Shot Master Password Initialization
def initialize_master_password():
    password_initialization_layout = [[sg.Text("Enter master password")],
                                  [sg.Input(placeholder='Password', key='-MASTERPASS_INIT-')],
                                  [sg.Submit()]]
    window = sg.Window('ZeroWord', password_initialization_layout)
    event, values = window.read(close=True)
    password = None
    if event == "Submit":
        password = values['-MASTERPASS_INIT-']
    if password is None:
        exit()
    hashed_password = passwordHasher.hash(password)
    with open(MASTER_FILE, "w") as f:
        f.write(hashed_password)
    sg.popup("Master password initialized and saved.")

# Master Password Verification
def verify_master_password():
    tries = 3
    while tries > 0:
        password_verification_layout = [[sg.Text("Enter master password")],
                         [sg.Input(placeholder='Password', key='-MASTERPASS_IN-', password_char='*')],
                         [sg.Submit()]]

        window = sg.Window('ZeroWord', password_verification_layout)

        event, values = window.read(close=True)
        if event == sg.WIN_CLOSED:
            return None
        if event == "Submit":
            input_password = values['-MASTERPASS_IN-']
        with open(MASTER_FILE, "r") as f:
            stored_hashed_password = f.read()
        try:
            passwordHasher.verify(stored_hashed_password, input_password)
            sg.popup("Master password verified.")
            return input_password
        except Exception:
            tries -= 1
            sg.popup(f"Incorrect password. {tries} tries left.")
    sg.popup_auto_close("Too many failed attempts. Exiting.")
    return None


def derive_vault_key(master_password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=64 * 1024, # 64 MB
        parallelism=4,
        hash_len=32, # 32-byte key
        type=Type.ID,
    )


def initialize_vault(master_password: str):
    vault_salt = os.urandom(16)
    with open(VAULT_SALT_FILE, "wb") as f:
        f.write(vault_salt)

    vault_key = derive_vault_key(master_password, vault_salt)

    plaintext_vault = b"[]"

    aesgcm = AESGCM(vault_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext_vault, associated_data=None)

    with open(VAULT_FILE, "wb") as f:
        f.write(ciphertext)
    with open(VAULT_NONCE_FILE, "wb") as f:
        f.write(nonce)

    sg.popup("Vault initialized and encrypted.")


def unlock_vault(master_password: str):
    with open(VAULT_SALT_FILE, "rb") as f:
        vault_salt = f.read()
    vault_key = derive_vault_key(master_password, vault_salt)

    with open(VAULT_NONCE_FILE, "rb") as f:
        nonce = f.read()
    with open(VAULT_FILE, "rb") as f:
        ciphertext = f.read()

    aesgcm = AESGCM(vault_key)
    plaintext_vault = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return plaintext_vault.decode("utf-8")

def lock_vault(master_password: str, vault_data):
    with open(VAULT_SALT_FILE, "rb") as f:
        vault_salt = f.read()
    vault_key = derive_vault_key(master_password, vault_salt)
    aesgcm = AESGCM(vault_key)

    new_plaintext_vault = json.dumps(vault_data).encode("utf-8")
    new_nonce = os.urandom(12)
    new_ciphertext = aesgcm.encrypt(new_nonce, new_plaintext_vault, associated_data=None)

    with open(VAULT_FILE, "wb") as f:
        f.write(new_ciphertext)
    with open(VAULT_NONCE_FILE, "wb") as f:
        f.write(new_nonce)

def add_password_entry(entry: dict, master_password: str):
    vault_data = json.loads(unlock_vault(master_password))
    vault_data.append(entry)

    lock_vault(master_password, vault_data)

    sg.popup("Password entry added to the vault.")


def edit_password_entry(master_password: str, entry_to_edit: dict):
    new_entry = entry_to_edit
    vault_data = json.loads(unlock_vault(master_password))
    for entry in vault_data:
        if entry == entry_to_edit:
            entry_edit_layout = [[sg.Text("Name: "), sg.Input(size=(32,1), default_text=str(entry['name']), key='-NEW_NAME-')],
                                 [sg.Text("Username: "), sg.Input(size=(32,1), default_text=str(entry['username']), key='-NEW_USERNAME-')],
                                 [sg.Text("Password: "), sg.Input(size=(32,1), default_text=str(entry['password']), key='-NEW_PASSWORD-')],
                                 [sg.Submit()]]
            window = sg.Window('Edit Entry', entry_edit_layout, modal=True)
            event, values = window.read(close=True)
            if event == "Submit":
                new_entry = {"name": values['-NEW_NAME-'],
                             "username": values['-NEW_USERNAME-'],
                             "password": values['-NEW_PASSWORD-']}
                vault_data[vault_data.index(entry)] = new_entry

    lock_vault(master_password, vault_data)

    sg.popup("Password entry edited.")
    return new_entry

def delete_password_entry(master_password: str, entry_to_del: dict):
    vault_data = json.loads(unlock_vault(master_password))
    for entry in vault_data:
        if entry == entry_to_del:
            vault_data.remove(entry)

    lock_vault(master_password, vault_data)

    sg.popup("Password entry deleted from the vault.")

def generate_password(min_length: int, max_length: int, forbidden_chars: str, required_chars: dict):
    lowercase_letters = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z']
    uppercase_letters = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z']
    numbers = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9']
    special = ['!', '#', '$', '%', '&', '=', '-', '*', '+', '_', '?', '~']

    pass_length = (random.choice(range(min_length, max_length + 1)))
    forbidden_list = list(forbidden_chars)

    # Remove forbidden characters from our pool
    for char in forbidden_list:
        if char in lowercase_letters:
            lowercase_letters.remove(char)
        elif char in uppercase_letters:
            uppercase_letters.remove(char)
        elif char in numbers:
            numbers.remove(char)
        elif char in special:
            special.remove(char)

    char_pool = lowercase_letters + uppercase_letters + numbers + special

    password = []

    if required_chars["RequireLower"]:
        password.append(random.choice(lowercase_letters))
    if required_chars["RequireUpper"]:
        password.append(random.choice(uppercase_letters))
    if required_chars["RequireNum"]:
        password.append(random.choice(numbers))
    if required_chars["RequireSpecial"]:
        password.append(random.choice(special))

    for i in range(0, pass_length):
        if len(password) < pass_length:
            password.append(random.choice(char_pool))
        else:
            break

    random.shuffle(password)

    return ''.join(password)


def list_password_entries(master_password: str):
    vault_data = json.loads(unlock_vault(master_password))
    print("\nStored Password Entries:\n")
    for entry in vault_data:
        print(f"Name: {entry['name']}, Username: {entry['username']}, Password: {entry['password']}")


def get_password_entry(master_password: str, entry_name: str):
    vault_data = json.loads(unlock_vault(master_password))
    for entry in vault_data:
        if entry['name'] == entry_name:
            return entry

    return None

def view_password_entry(master_password: str, entry: dict):
    password_details_layout = [[sg.Text(f"Name: {entry['name']}", key='-NAME-')],
                                           [sg.Text(f"Username: {entry['username']}", key='-USERNAME-'), sg.Button('Copy', key='-USERNAME_COPY-')],
                                           [sg.Text(f"Password: {entry['password']}", key='-PASSWORD-'), sg.Button('Copy', key='-PASSWORD_COPY-')],
                                           [sg.Button('Edit Entry', key='-EDIT-'), sg.Button('Delete Entry', key='-DEL_ENTRY-')]]
    window = sg.Window('ZeroWord', password_details_layout, element_justification='center', modal=True)
    while True:
        event, values = window.read()
        if event == sg.WINDOW_CLOSED:
            break
        if event == '-USERNAME_COPY-':
            pyperclip.copy(str(entry['username']))
        if event == '-PASSWORD_COPY-':
            pyperclip.copy(str(entry['password']))
        if event == '-EDIT-':
            entry = edit_password_entry(master_password, entry)
            window.make_modal()
            window['-NAME-'].update(f"Name: {entry['name']}")
            window['-USERNAME-'].update(f"Username: {entry['username']}")
            window['-PASSWORD-'].update(f"Password: {entry['password']}")
        if event == '-DEL_ENTRY-':
            if sg.popup_yes_no('Are you sure you want to delete this password entry?') == 'Yes':
                delete_password_entry(master_password, entry)
                break
    window.close()


def get_entry_names(master_password: str):
    try:
        with open(VAULT_SALT_FILE, "rb") as f:
            vault_salt = f.read()
        vault_key = derive_vault_key(master_password, vault_salt)
    except:
        return []

    with open(VAULT_NONCE_FILE, "rb") as f:
        nonce = f.read()
    with open(VAULT_FILE, "rb") as f:
        ciphertext = f.read()

    aesgcm = AESGCM(vault_key)
    plaintext_vault = aesgcm.decrypt(nonce, ciphertext, associated_data=None)

    vault_data = json.loads(plaintext_vault.decode("utf-8"))
    entry_names = []
    for entry in vault_data:
        entry_names.append(entry['name'])

    return entry_names


def main():
    if not os.path.exists(MASTER_FILE):
        initialize_master_password()
        master_password = verify_master_password()
        if master_password is None:
            return
        initialize_vault(master_password)
    else:
        master_password = verify_master_password()
        if master_password is None:
            return


     # Column for passwords
    column_layout1 = [[sg.Input(size=(32,1), placeholder='Search', key='-SEARCH-', enable_events=True)],
                       [sg.Listbox(values=get_entry_names(master_password), size=(32, 24), key='-LIST-', enable_events=True, select_mode=sg.LISTBOX_SELECT_MODE_SINGLE)]]

     # Column for password creation and generation settings
    column_layout2 = [[sg.Text("Add New Username/Password", font=("Calibri", 18))],
                     [sg.Input(size=(32,1), placeholder='Name', key='-NEWPASS_NAME-')],
                     [sg.Input(size=(32,1), placeholder='Username', key='-NEWPASS_USERNAME-')],
                     [sg.Input(size=(32,1), placeholder='Password', key='-NEWPASS_PASSWORD-')],
                     [sg.Button('Add')],
                     [sg.HorizontalSeparator(color='black')],
                     [sg.Text("Generate Password", font=("Calibri", 18))],
                     [sg.Text("Min Length: ", font=("Calibri", 12)), sg.Input(size=(4,1), justification='Left', key='-GENPASS_MINLENGTH-', default_text='8', enable_events=True)],
                     [sg.Text("Max Length: ", font=("Calibri", 12)), sg.Input(size=(4,1), justification='Left', key='-GENPASS_MAXLENGTH-', default_text='32', enable_events=True)],
                     [sg.Checkbox('Require Uppercase?', key='-GENPASS_REQUPPER-')],
                     [sg.Checkbox('Require Lowercase?', key='-GENPASS_REQLOWER-')],
                     [sg.Checkbox('Require Numbers?', key='-GENPASS_REQNUMS-')],
                     [sg.Checkbox('Require Special?', key='-GENPASS_REQSPEC-')],
                     [sg.Text("Forbidden Characters: ", font=("Calibri", 12)), sg.Input(size=(12,1), key='-GENPASS_FORBIDDENCHARS-')],
                     [sg.Button('Generate')]]

    layout = [[sg.Column(column_layout1, element_justification='left'), sg.VerticalSeparator(color='black'), sg.Column(column_layout2, element_justification='left')]]

    window = sg.Window('ZeroWord', layout)

    while True:
         event, values = window.read()
         if event == sg.WIN_CLOSED:
             break

         if event == '-SEARCH-':
             search_term = values['-SEARCH-'].lower()
             if search_term:
                 # Filter items (case-insensitive)
                 filtered_items = [item for item in get_entry_names(master_password) if search_term in item.lower()]
                 window['-LIST-'].update(values=filtered_items)
             else:
                 # Restore full list if search box is cleared
                 window['-LIST-'].update(values=get_entry_names(master_password))

         if event == 'Add':
             add_password_entry({"name": values['-NEWPASS_NAME-'],
                                "username": values['-NEWPASS_USERNAME-'],
                                "password": values['-NEWPASS_PASSWORD-']},
                                master_password)
             window['-LIST-'].update(values=get_entry_names(master_password))
             window['-NEWPASS_NAME-'].update('')
             window['-NEWPASS_USERNAME-'].update('')
             window['-NEWPASS_PASSWORD-'].update('')

         # MinLength Input Validation
         if event == '-GENPASS_MINLENGTH-' and values['-GENPASS_MINLENGTH-']:
             try:
                 minlength = int(values['-GENPASS_MINLENGTH-'])
             except:
                 if not (len(values['-GENPASS_MINLENGTH-']) == 1 and values['-GENPASS_MINLENGTH-'][0] == '-'):
                     window['-GENPASS_MINLENGTH-'].update(values['-GENPASS_MINLENGTH-'][:-1])

         # MaxLength Input Validation
         if event == '-GENPASS_MAXLENGTH-' and values['-GENPASS_MAXLENGTH-']:
             try:
                 maxlength = int(values['-GENPASS_MAXLENGTH-'])
             except:
                 if not (len(values['-GENPASS_MAXLENGTH-']) == 1 and values['-GENPASS_MAXLENGTH-'][0] == '-'):
                     window['-GENPASS_MAXLENGTH-'].update(values['-GENPASS_MAXLENGTH-'][:-1])

         if event == 'Generate':
             minlength = int(values['-GENPASS_MINLENGTH-'])
             maxlength = int(values['-GENPASS_MAXLENGTH-'])
             if minlength is None or maxlength is None:
                 sg.popup_no_titlebar('Please include both minimum and maximum password lengths.')
             else:
                 pyperclip.copy(str((generate_password(minlength,
                                                  maxlength,
                                                  values['-GENPASS_FORBIDDENCHARS-'],
                                                  {"RequireUpper": values['-GENPASS_REQUPPER-'],
                                                   "RequireLower": values['-GENPASS_REQLOWER-'],
                                                   "RequireNum": values['-GENPASS_REQNUMS-'],
                                                   "RequireSpecial": values['-GENPASS_REQSPEC-']}))))
                 sg.popup_auto_close('Password successfully generated and copied to clipboard.')

         if event == '-LIST-' and values['-LIST-']:
             entry = get_password_entry(master_password, values['-LIST-'][0])
             if entry is not None:
                view_password_entry(master_password, entry)
                window['-LIST-'].update(values=get_entry_names(master_password))

    window.close()


if __name__ == "__main__":
    main()
