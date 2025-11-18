import argparse
import sys
import pprint
import datetime
from typing import Optional, List, Dict, Any, Tuple
from tabulate import tabulate

# Assuming zkreader is available, this line is required for type hints and functionality
from zkreader.ZKReader import ZKReaderClient, DeviceInfo 

PORT = 4370
# Default CIDR to scan if no IP is provided for 'get-attendance'
DEFAULT_CIDR = "192.168.1.0/24" 


def handle_scan(cidr: str):
    """Scan a CIDR range and print a table of discovered devices (ZK + errors)."""
    print(f"Scanning {cidr} on port {PORT} ...")
    results = ZKReaderClient.scan_network(cidr, port=PORT)
    # Show devices that are ZK or have errors for cleaner output
    report = [d for d in results if d.state.startswith("ZK") or "Error" in d.state]
    if not report:
        print(f"No ZK-compatible devices found responding to protocol handshake on port {PORT}.")
        return
    table = [d.to_list() for d in report]
    headers = ["IP Address", "State", "Device Name", "FW Version", "Attendance Count"]
    print(tabulate(table, headers=headers, tablefmt="fancy_grid"))


def handle_get_device_info(ip: str):
    """Connects to one device, fetches and displays basic info."""
    print(f"--- Querying basic info for {ip}:{PORT} ---")
    
    # Use the class method to quickly check the device and get all available info
    device_info = ZKReaderClient.check_device(ip, PORT)
    
    if device_info.state == "Offline":
        print(f"Device at {ip}:{PORT} is Offline or unreachable. Aborting.")
        return
    
    # Format and print the detailed info
    data = [
        ["IP Address", device_info.ip],
        ["Status", device_info.state],
        ["Device Model", device_info.device_name],
        ["Firmware Version", device_info.fw_version],
        ["User/Attendance Count", device_info.attendance_count],
    ]
    
    print(tabulate(data, headers=["Attribute", "Value"], tablefmt="fancy_grid"))
    
    if "mock" in device_info.state.lower():
        print("\nNote: Details like Device Model and User Count are mock data (pyzk unavailable or connect failed).")
    print("---------------------------------")


def handle_get_all_users(ip: str):
    """Connect to one device and fetch all users, displaying them in a table."""
    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return
    print(f"--- Fetching all users from {ip} ---")
    users = client.get_all_users()
    client.disconnect()

    if not users:
        print("No users retrieved or an error occurred.")
    else:
        # Define headers and extract data in the specified order
        # Ensure 'Group ID' is included now that we support group modification
        headers = ["UID", "Enroll ID", "Name", "Privilege", "Group ID"]
        table_data = []

        for user in users:
            row = [
                user.get('uid', 'N/A'),
                user.get('user_id', 'N/A'),
                user.get('name', 'N/A'),
                user.get('privilege', 'N/A'),
                user.get('group_id', 'N/A'), 
            ]
            table_data.append(row)
            
        print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))

    print("--------------------------")


def handle_get_user_by_id(ip: str, user_id: int):
    """Connects to one device, fetches a single user, and displays info in a table."""
    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return
    print(f"--- Fetching user ID: {user_id} from {ip} ---")
    user_info = client.get_user_by_id(user_id)
    client.disconnect()

    if user_info:
        # Prepare for vertical tabulation (Attribute | Value)
        data = []
        # Prioritize important keys for display order
        # 'group_id' is important for the next step, so ensure it's displayed if present
        display_keys = ['user_id', 'uid', 'name', 'privilege', 'group_id', 'enabled', 'status_code']
        
        for key in display_keys:
            value = user_info.get(key)
            if value is not None:
                # Format key for display (e.g., user_id -> User id)
                display_key = key.replace('_', ' ').capitalize()
                data.append([display_key, value])

        if data:
            print(tabulate(data, headers=["Attribute", "Value"], tablefmt="fancy_grid"))
        else:
            print(f"User ID {user_id} was retrieved, but no details were available.")
    else:
        print(f"User ID {user_id} was not retrieved.")
    print("---------------------------------")


def run_get_user(args):
    """
    Wrapper function to call handle_get_user_by_id from the CLI.
    Manually handles string-to-integer conversion to provide better error messages.
    """
    try:
        # Manual type conversion for robust error handling
        user_id = int(args.user_id)
    except ValueError:
        print("\nError: The user ID must be a valid integer.")
        print("Please check your input for non-numeric characters, spaces, or leading/trailing characters.")
        sys.exit(1)
        
    handle_get_user_by_id(
        ip=args.ip,
        user_id=user_id
    )


def handle_set_user_data(ip: str, user_id: int, new_group: int): 
    """
    Connects to one device, fetches the full user record by Enroll ID (for display only), 
    and uses the dedicated client method to update the group ID.
    """ 
    # Group ID validation based on ZKTeco standard range
    if new_group < 0 or new_group > 14: 
        print(f"Error: New access group ID must be between 0 and 14.")
        return

    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return
    
    print(f"\n--- Attempting to set User ID {user_id}'s access group to {new_group} on {ip} ---")
    
    # 1. FETCH THE CURRENT USER DATA (for informational display only)
    user_data = client.get_user_by_id(user_id)
    
    if not user_data:
        print(f"ERROR: User ID {user_id} not found on device {ip}. Aborting.")
        client.disconnect()
        return

    # 2. PERFORM THE MODIFICATION USING THE DEDICATED CLIENT METHOD
    print(f" > Current Group ID is: {user_data.get('group_id')}. Updating to {new_group}...")
    
    try:
        success = client.set_user_group(int(user_id), int(new_group))
        
        if success:
            print(f"\n✅ SUCCESS: User ID {user_id} access group updated from {user_data.get('group_id')} to {new_group}.")
            
            # Optional: Verify the change by fetching the user again
            print("Verifying change...")
            updated_user = client.get_user_by_id(user_id)
            if updated_user:
                print(f"✅ Verified: User ID {user_id} is now in group {updated_user.get('group_id')}")
            else:
                print("⚠️  Could not verify change (user not found after update)")
                
        else:
            print(f"\n❌ FAILED: Could not update user ID {user_id}'s access group.")
            
    except Exception as e:
        print(f"❌ ERROR: Exception during set_user_group call for {ip}: {e}")
        print("Status: User access group modification failed.")
    finally:
        if client.is_connected:
            client.disconnect()

    print("---------------------------------")


def run_set_group(args):
    """
    Wrapper function to call handle_set_user_data from the CLI.
    """
    try:
        # We perform the type conversion here.
        user_id = int(args.user_id)
        new_group = int(args.new_group)
    except ValueError:
        print("\nError: Both --user-id and --new-group must be valid integers.")
        print("Please check your input for non-numeric characters, spaces, or leading/trailing characters.")
        # Exit the application gracefully after an argument error
        sys.exit(1)

    # Call the new function that handles the get-modify-set process
    handle_set_user_data(
        ip=args.ip,
        user_id=user_id,
        new_group=new_group
    )

    print("---------------------------------")


def handle_test_set_user(ip: str, user_id: Optional[int] = None):
    """
    Test the set_user functionality by trying to update a user with the same data.
    """
    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return

    print(f"--- Testing set_user functionality on {ip} ---")
    
    try:
        # Get all users
        users = client.zk.get_users()
        if not users:
            print("No users found to test with")
            return False
            
        # Find the target user
        target_user = None
        if user_id is not None:
            target_user_id_str = str(user_id)
            for user in users:
                current_user_id = getattr(user, 'user_id', None)
                if current_user_id is not None and str(current_user_id) == target_user_id_str:
                    target_user = user
                    break
        else:
            # Use the first user
            target_user = users[0]
            
        if target_user is None:
            print(f"User ID {user_id} not found")
            return False
            
        print(f"Testing with user: {target_user.user_id} (UID: {target_user.uid})")
        print(f"User details: name='{target_user.name}', privilege={target_user.privilege}, group_id='{target_user.group_id}', card={target_user.card}")
        
        # Method 3: Direct parameter approach
        print("\nMethod 3: Direct parameter approach (bypassing User class)...")
        try:
            success = client.zk.set_user(
                uid=target_user.uid,
                name=target_user.name,
                privilege=target_user.privilege,
                password=target_user.password,
                group_id=target_user.group_id,
                user_id=target_user.user_id,
                card=target_user.card
            )
            print(f"Result: {'SUCCESS' if success else 'FAILED'}")
            return success  # Return here
            
        except Exception as e:
            print(f"Exception during set_user: {e}")
            import traceback
            traceback.print_exc()
            return False  # Return False on exception
            
    except Exception as e:
        print(f"ERROR during test: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        if client.is_connected:
            client.disconnect()


def run_test_set_user(args):
    """
    Wrapper function to call handle_test_set_user from the CLI.
    """
    user_id = None
    if args.user_id:
        try:
            user_id = int(args.user_id)
        except ValueError:
            print("Error: user-id must be a valid integer")
            sys.exit(1)
            
    handle_test_set_user(
        ip=args.ip,
        user_id=user_id
    )


def _parse_dates(start_dt_str: Optional[str], end_dt_str: Optional[str]) -> Optional[Tuple[Optional[datetime.datetime], Optional[datetime.datetime]]]:
    """Helper to parse date strings for filtering."""
    start_dt = None
    end_dt = None
    try:
        if start_dt_str:
            # datetime.datetime.fromisoformat handles formats like YYYY-MM-DD and YYYY-MM-DDTHH:MM:SS
            start_dt = datetime.datetime.fromisoformat(start_dt_str)
        if end_dt_str:
            end_dt = datetime.datetime.fromisoformat(end_dt_str)
        return start_dt, end_dt
    except ValueError:
        print("Error: Invalid date format. Use ISO 8601 format (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS).")
        return None

def _handle_multi_device_attendance(cidr: str, start_dt_str: Optional[str], end_dt_str: Optional[str]):
    """
    Scans the network, finds ZK devices, retrieves all attendance logs, 
    and presents a consolidated report.
    """
    date_range = _parse_dates(start_dt_str, end_dt_str)
    if date_range is None:
        return
        
    start_dt, end_dt = date_range

    print(f"\n--- Scanning {cidr} for ZK devices to fetch attendance logs ---")
    
    # 1. Scan the network
    device_results: List[DeviceInfo] = ZKReaderClient.scan_network(cidr, port=PORT)
    # Filter for successfully identified ZK devices (including mock ones)
    zk_devices = [d for d in device_results if d.state.startswith("ZK Device")]
    
    if not zk_devices:
        print("No ZK-compatible devices found to retrieve logs from.")
        return

    print(f"\nFound {len(zk_devices)} ZK device(s). Connecting and retrieving logs...")
    
    all_logs: List[Dict[str, Any]] = []
    
    # 2. Retrieve logs from each device
    for device in zk_devices:
        ip = device.ip
        client = ZKReaderClient(ip, PORT)
        
        # Override mock device name with actual probed name if available
        device_name = device.device_name
        
        if not client.connect():
            print(f" > FAILED to connect to {ip} ({device_name}). Skipping.")
            continue
            
        print(f" > Successfully connected to {ip} ({device_name}). Fetching logs...")
        
        logs = client.get_attendance(start_dt, end_dt)
        client.disconnect()
        
        if logs:
            print(f" > Retrieved {len(logs)} logs from {ip}.")
            # Add IP and device name to logs for consolidated report
            for log in logs:
                log['ip'] = ip
                log['device_name'] = device_name
            all_logs.extend(logs)
        else:
            print(f" > No logs retrieved from {ip}.")

    print("\n--- Consolidated Attendance Log Report ---")
    
    if not all_logs:
        print("No attendance logs found across all connected devices.")
        return
        
    # Sort logs by timestamp for chronological output
    all_logs.sort(key=lambda x: x.get('timestamp', ''))

    # Prepare data for the table
    headers = ["Device IP", "Device Name", "User ID", "Timestamp", "Verify Type", "Punch State", "Work Code"]
    
    table_data = []
    for log in all_logs:
        row = [
            log.get('ip', 'N/A'),
            log.get('device_name', 'N/A'),
            log.get('user_id', 'N/A'),
            log.get('timestamp', 'N/A'),
            log.get('verify_type', 'N/A'),
            log.get('punch_state', 'N/A'),
            log.get('work_code', 'N/A'),
        ]
        table_data.append(row)
        
    print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))

    print("------------------------------------------")


def handle_get_attendance(ip: Optional[str], start_dt_str: Optional[str], end_dt_str: Optional[str]):
    """
    Connects to one device or scans the network (if no IP is given) 
    and fetches attendance logs, optionally filtered by time.
    """
    # Case 2: No IP provided -> multi-device network scan
    if not ip:
        print(f"No IP provided, initiating network scan on {DEFAULT_CIDR}...")
        _handle_multi_device_attendance(DEFAULT_CIDR, start_dt_str, end_dt_str)
        return

    # Case 1: IP provided -> single device operation (existing logic)
    date_range = _parse_dates(start_dt_str, end_dt_str)
    if date_range is None:
        return
        
    start_dt, end_dt = date_range

    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return
        
    filter_msg = ""
    if start_dt:
        filter_msg += f" from {start_dt.strftime('%Y-%m-%d %H:%M:%S')}"
    if end_dt:
        filter_msg += f" until {end_dt.strftime('%Y-%m-%d %H:%M:%S')}"
        
    print(f"--- Fetching attendance logs for {ip}{filter_msg} ---")
    
    logs = client.get_attendance(start_dt, end_dt)
    client.disconnect()

    if not logs:
        print("No attendance logs retrieved or an error occurred.")
    else:
        print(f"Retrieved {len(logs)} log entries.")
        # Simplified headers for single device
        headers = ["User ID", "Timestamp", "Device Name", "Verify Type", "Punch State", "Work Code"]
        
        table_data = []
        for log in logs:
            row = [
                log.get('user_id', 'N/A'),
                log.get('timestamp', 'N/A'),
                log.get('device_name', 'N/A'),
                log.get('verify_type', 'N/A'),
                log.get('punch_state', 'N/A'),
                log.get('work_code', 'N/A'),
            ]
            table_data.append(row)
            
        print(tabulate(table_data, headers=headers, tablefmt="fancy_grid"))

    print("--------------------------")


def handle_clear_attendance(ip: str):
    """Connects to one device and clears all attendance logs."""
    client = ZKReaderClient(ip, PORT)
    if not client.connect():
        print("Could not establish connection (pyzk unavailable or connect failed). Aborting.")
        return

    print(f"--- Attempting to clear all attendance logs from {ip} ---")
    
    try:
        success = client.clear_attendance()
        if success:
            print(f"SUCCESS: All attendance logs cleared from {ip}.")
        else:
            print(f"FAILURE: Could not clear attendance logs from {ip}. Check connectivity and device permissions.")
    except Exception as e:
        print(f"ERROR: An exception occurred while clearing logs: {e}")
    finally:
        client.disconnect()

    print("---------------------------------")


def main():
    parser = argparse.ArgumentParser(
        description="CLI utility for ZKTeco Reader operations "
        "(scan <cidr> | ip <ip> | all <ip> | get-user <ip> <user_id> | set-group --ip <ip> --user-id <user_id> --new-group <group_id> | test-set-user --ip <ip> [--user-id <user_id>] | get-attendance [ip] | clear-attendance <ip>)."
    )
    # Use the func=handler pattern for cleaner execution
    subparsers = parser.add_subparsers(title="Available Commands", dest="command", required=True)

    # 'ip' command
    p_ip = subparsers.add_parser("ip", help="Get basic status and model info from a single device.")
    p_ip.add_argument("ip", type=str, help="Device IP (e.g., 192.168.1.100)")
    p_ip.set_defaults(func=lambda args: handle_get_device_info(args.ip))
    
    # 'scan' command e.g: python .\cli.py scan 192.168.1.0/24
    p_scan = subparsers.add_parser("scan", help="Scan a CIDR range for devices (port 4370).")
    p_scan.add_argument("cidr", type=str, help="CIDR to scan (e.g., 192.168.1.0/24)")
    p_scan.set_defaults(func=lambda args: handle_scan(args.cidr))

    # 'all' command
    p_all = subparsers.add_parser("all", help="Get all users from a single reader (pyzk required).")
    p_all.add_argument("ip", type=str, help="Device IP (e.g., 192.168.1.100)")
    p_all.set_defaults(func=lambda args: handle_get_all_users(args.ip))

    # 'get-user' command (FIXED: Uses type=str for robust parsing, conversion is handled in run_get_user)
    p_id = subparsers.add_parser("get-user", help="Get one user by enroll id from a device (pyzk required).")
    p_id.add_argument("ip", type=str, help="Device IP")
    p_id.add_argument("user_id", type=str, help="Enroll/User ID") # NOW TYPE=STR
    p_id.set_defaults(func=run_get_user)

    # 'set-group' subcommand (FIXED: Uses type=str for robust parsing, conversion is handled in run_set_group)
    set_group_parser = subparsers.add_parser(
        "set-group",
        help="Change a user's access group ID on a ZKTeco device by fetching and resending the full user record."
    )
    set_group_parser.add_argument(
        "--ip",
        required=True,
        type=str,
        help="IP address of the ZKTeco device."
    )
    set_group_parser.add_argument(
        "--user-id",
        type=str,
        required=True,
        help="The Enroll ID (the 'User id' field, likely '1') of the user to modify."
    )
    set_group_parser.add_argument(
        "--new-group",
        type=str,
        required=True,
        help="The new access Group ID (0-14)."
    )
    set_group_parser.set_defaults(func=run_set_group)

    # 'test-set-user' command for debugging
    test_set_user_parser = subparsers.add_parser(
        "test-set-user",
        help="Test the set_user functionality by updating a user with identical data (for debugging)."
    )
    test_set_user_parser.add_argument(
        "--ip",
        required=True,
        type=str,
        help="IP address of the ZKTeco device."
    )
    test_set_user_parser.add_argument(
        "--user-id",
        type=str,
        required=False,
        help="[Optional] The Enroll ID of the user to test with. If omitted, uses the first user."
    )
    test_set_user_parser.set_defaults(func=run_test_set_user)
    
    # 'get-attendance' command
    p_attendance = subparsers.add_parser(
        "get-attendance", 
        help="Get attendance logs from a single device, OR scan the network if no IP is provided."
    )
    p_attendance.add_argument(
        "ip", 
        type=str, 
        nargs='?', 
        default=None, 
        help="[Optional] Device IP. If omitted, scans the network using DEFAULT_CIDR."
    )
    p_attendance.add_argument(
        "--start", 
        type=str, 
        required=False, 
        default=None, 
        help="Start date/time in ISO 8601 format (e.g., 2024-01-01 or 2024-01-01T10:00:00)"
    )
    p_attendance.add_argument(
        "--end", 
        type=str, 
        required=False, 
        default=None, 
        help="End date/time in ISO 8601 format (e.g., 2024-01-31 or 2024-01-31T23:59:59)"
    )
    p_attendance.set_defaults(func=lambda args: handle_get_attendance(args.ip, args.start, args.end))
    
    # 'clear-attendance' command
    p_clear_attendance = subparsers.add_parser(
        "clear-attendance", 
        help="Clear all attendance logs from a single reader (DANGER: DATA LOSS)."
    )
    p_clear_attendance.add_argument("ip", type=str, help="Device IP")
    p_clear_attendance.set_defaults(func=lambda args: handle_clear_attendance(args.ip))

    # Parse arguments and call the appropriate function defined by set_defaults
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)
        
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()