import streamlit as st
import os
import stat
import platform
import pwd
import grp

def detect_os_from_path(path):
    """
    Detect the operating system based on the path format.
    - If path starts with '/', assume Unix-like (Linux, macOS)
    - If path has ':' as second character (e.g., C:\), assume Windows
    - Otherwise, assume current OS
    """
    if os.path.isabs(path):
        if path.startswith('/'):
            return 'unix'
        elif len(path) > 1 and path[1] == ':' and (len(path) > 2 and path[2] in ('\\', '/')):
            return 'windows'
    # For relative paths or unrecognized, use current OS
    return platform.system().lower()

def check_permissions(path):
    """
    Check file or folder permissions based on detected OS from path.
    If it's a folder, also list the files inside.
    """
    detected_os = detect_os_from_path(path)
    current_os = platform.system().lower()

    if not os.path.exists(path):
        return f"Path '{path}' does not exist on this system."

    if detected_os == 'windows' and current_os != 'windows':
        return f"Path appears to be from {detected_os} OS, but running on {current_os}. Cannot check permissions accurately."

    st = os.stat(path)
    is_dir = os.path.isdir(path)

    result = ""
    if detected_os == 'windows':
        # On Windows, use os.access for basic permissions
        readable = os.access(path, os.R_OK)
        writable = os.access(path, os.W_OK)
        executable = os.access(path, os.X_OK)
        result = f"Windows permissions for {'folder' if is_dir else 'file'} '{path}':\n" \
                 f"  Readable: {readable}\n" \
                 f"  Writable: {writable}\n" \
                 f"  Executable: {executable}"
    else:  # Unix-like
        mode = st.st_mode
        perms = stat.filemode(mode)
        uid = st.st_uid
        gid = st.st_gid
        try:
            owner = pwd.getpwuid(uid).pw_name
        except KeyError:
            owner = str(uid)
        try:
            group = grp.getgrgid(gid).gr_name
        except KeyError:
            group = str(gid)
        result = f"Unix permissions for {'folder' if is_dir else 'file'} '{path}': {perms}\n" \
                 f"Owner: {owner}, Group: {group}"

    if is_dir:
        try:
            files = os.listdir(path)
            result += f"\n\nFiles in the folder:\n" + "\n".join(files)
        except PermissionError:
            result += "\n\nCannot list files: Permission denied."

        # Security analysis for folders
        if detected_os != 'windows':
            # For Unix-like
            if (mode & stat.S_IWOTH):  # Others have write permission
                security = "Insecure: Others have write access to the folder."
            elif (mode & stat.S_IWGRP):  # Group has write
                security = "Potentially insecure: Group has write access."
            else:
                security = "Secure: Only owner has write access."
            result += f"\n\nSecurity Analysis: {security}"
        else:
            # For Windows, basic check
            if writable:
                security = "Writable: Check if this is intended."
            else:
                security = "Not writable by current user."
            result += f"\n\nSecurity Analysis: {security}"

    return result

st.title("OS-Specific File/Folder Permission Checker")

st.write("Enter the path of a file or folder to check its permissions. The OS will be analyzed based on the path format.")

path = st.text_input("Path:", placeholder="e.g., /home/user/file.txt or C:\\Users\\user\\file.txt")

if st.button("Check Permissions"):
    if path:
        result = check_permissions(path)
        st.write(result)
    else:
        st.write("Please enter a path.")