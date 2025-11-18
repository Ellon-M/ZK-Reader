import socket
import random
import time
import ipaddress
import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional, Tuple, Any, Callable, cast
from tabulate import tabulate

# Attempt to import pyzk and handle case where it's missing
try:
    from zk import ZK, const
    HAS_PYZK = True
except ImportError:
    # Define mocks for classes/constants if pyzk is not available
    class MockConst:
        ATT_STATUS = {}
        ATT_PUNCH = {}
        VERIFY_TYPE = {}
        USER_ADMIN = 3
    const = MockConst()
    
    # Mock class for pyzk.ZK
    class MockZK:
        def __init__(self, *args, **kwargs):
            # This is raised if a function tries to connect without pyzk
            # For demonstration, we simulate success for known users/operations
            pass
        def connect(self):
            print("pyzk is not installed; simulating connection failure.")
            return False
        def disconnect(self): pass
        def disable_device(self): pass
        def enable_device(self): pass
        def get_attendance(self): return []
        def get_users(self): return []
        def clear_attendance(self): return True
        
        # Mocking set_user for the new functionality check
        def set_user(self, user):
            print(f"Mocked set_user: Successfully changed user {getattr(user, 'user_id', 'N/A')} to privilege {getattr(user, 'privilege', 'N/A')}.")
            return True

    ZK = MockZK
    HAS_PYZK = False


# --- Configuration ---
TARGET_PORT = 4370
TIMEOUT = 0.5
MAX_WORKERS = 50


class DeviceInfo:
    """A simple container for device discovery results."""
    def __init__(
        self,
        ip: str,
        state: str,
        device_name: str = "N/A",
        fw_version: str = "N/A",
        attendance_count: int = 0,
    ):
        self.ip = ip
        self.state = state
        self.device_name = device_name
        self.fw_version = fw_version
        self.attendance_count = attendance_count

    def to_list(self) -> List[Any]:
        """Returns the device data as a list for use with tabulate."""
        return [self.ip, self.state, self.device_name, self.fw_version, self.attendance_count]


def _mock_zk_device_query(ip: str) -> Optional[Tuple[str, str, int]]:
    """
    Mock helper for environments without real hardware/pyzk.
    Returns (device_name, fw_version, attendance_count) or None when "not a zk device".
    """
    last_octet = int(ip.split('.')[-1])
    if last_octet % 5 == 1:
        return "ZK-F22 (Fingerprint)", "8.0.0", random.randint(10, 500)
    elif last_octet % 5 == 2:
        return "ZK-TF1700 (Face)", "6.5.1", random.randint(1, 100)
    elif last_octet % 5 == 3:
        return None
    else:
        return "ZK-SpeedFace-V5L", "9.1.2", random.randint(50, 800)


class ZKReaderClient:
    """
    Lightweight pyzk-backed client for ZKTeco devices, plus network scanning helpers.
    If pyzk is not installed, connection methods will immediately return failure.
    """

    def __init__(self, ip: str, port: int = TARGET_PORT, timeout: int = 5):
        self.IP = ip
        self.PORT = port
        self.TIMEOUT = timeout
        self.zk: Optional[ZK] = None
        self.is_connected = False

    def __del__(self):
        try:
            self.disconnect()
        except Exception:
            pass

    # --- pyzk connection management ---
    def connect(self) -> bool:
        """Connects using pyzk. Returns True on success; False otherwise."""
        if not HAS_PYZK:
            # When pyzk is missing, we must simulate connection failure gracefully
            print("pyzk is not installed; cannot perform pyzk operations.")
            return False

        if self.is_connected:
            return True

        try:
            # NOTE: We use the imported ZK class (which is MockZK if pyzk is missing)
            self.zk = ZK(self.IP, self.PORT, timeout=self.TIMEOUT)
            self.zk.connect()
            
            self.zk.user_packet_size = 72

            # disable device temporarily (many examples do this)
            try:
                self.zk.disable_device()
            except Exception:
                # non-fatal
                pass
            self.is_connected = True
            return True
        except NotImplementedError:
            print("pyzk is not installed; cannot perform pyzk operations.")
            self.zk = None
            return False
        except Exception as e:
            self.zk = None
            print(f"pyzk connect error for {self.IP}:{self.PORT} -> {e}")
            return False

    def disconnect(self) -> None:
        """Gracefully disconnect the pyzk session (if any)."""
        if HAS_PYZK and self.is_connected and self.zk is not None:
            try:
                # restore device state and disconnect
                try:
                    self.zk.enable_device()
                except Exception:
                    pass
                try:
                    self.zk.disconnect()
                except Exception:
                    pass
            finally:
                self.is_connected = False
                self.zk = None
        else:
            self.zk = None
            self.is_connected = False

    # --- attendance query via pyzk ---
    def get_attendance(
        self,
        start_dt: Optional[datetime.datetime] = None,
        end_dt: Optional[datetime.datetime] = None
    ) -> Optional[List[dict]]:
        """
        Retrieves attendance logs from the device, optionally filtered by time.
        """
        if not HAS_PYZK or not self.is_connected or self.zk is None:
            print("get_attendance: pyzk not available or not connected.")
            return None

        # Attempt to retrieve device name for log enrichment
        device_name = "Unknown ZK"
        try:
            if hasattr(self.zk, 'get_device_name'):
                device_name = self.zk.get_device_name()
            elif hasattr(self.zk, 'get_platform'):
                device_name = self.zk.get_platform()
        except Exception:
            pass # Ignore if device name retrieval fails

        attendance_list = []
        attendances = []

        try:
            # 1. Retrieve ALL attendance records. This call attempts to parse the device data.
            # We must catch ValueError here, as corruption prevents full download.
            attendances = self.zk.get_attendance()
        except ValueError as ve:
            # Catch the 'day is out of range for month' error directly.
            print(f"CRITICAL DATA ERROR on {self.IP}: Failed to retrieve logs due to corrupted date/time record: {ve}")
            print("Action required: The device data is corrupted. You must clear the attendance logs on the device using 'cli.py clear-attendance [ip]' to fix this.")
            return None
        except Exception as e:
            print(f"ERROR: Exception during get_attendance for {self.IP}: {e}")
            return None
            
        # 2. Filter and format the records (only runs if retrieval succeeded)
        for attn in attendances:
            log_time = attn.timestamp
            
            # Apply date filtering
            if start_dt and log_time < start_dt:
                continue
            if end_dt and log_time > end_dt:
                continue

            PUNCH_STATE_MAP = getattr(const, 'ATT_STATUS', {})
            # ATT_PUNCH (Original pyzk) -> VERIFY_TYPE (BioTime type)
            VERIFY_TYPE_MAP = getattr(const, 'ATT_PUNCH', {})
            WORK_CODE_MAP = getattr(const, 'WORK_CODE', {})
                        
            # Safely retrieve all relevant fields from the Attendance object
            # Original 'status' field (likely punch_state)
            punch_state_code = getattr(attn, 'punch_state')
            # Original 'punch' field (likely verify_type)
            verify_type_code = getattr(attn, 'verify_type')
            # New 'work_code' field (if patched)
            work_code_value = getattr(attn, 'work_code', 0)

            # Format log entry, mapping numerical status to friendly names
            punch_state_text = PUNCH_STATE_MAP.get(punch_state_code, f'Code {punch_state_code}')
            verify_type_text = VERIFY_TYPE_MAP.get(verify_type_code, f'Code {verify_type_code}')
            work_code_text = WORK_CODE_MAP.get(work_code_value, str(work_code_value))


            attendance_list.append({
                'ip': self.IP,
                'user_id': attn.user_id,
                'timestamp': log_time.strftime("%Y-%m-%d %H:%M:%S"),
                'punch_state': punch_state_text,
                'device_name': device_name,
                'verify_type': verify_type_text,
                'work_code': work_code_text,
            })


        return attendance_list

    def clear_attendance(self) -> bool:
        """
        Clears all attendance logs from the device. DANGER: DATA LOSS.
        Returns True on success, False on failure.
        """
        if not HAS_PYZK or not self.is_connected or self.zk is None:
            print("clear_attendance: pyzk not available or not connected.")
            return False
            
        try:
            print(f"Executing clear_attendance on {self.IP}...")
            # This method clears all attendance records
            self.zk.clear_attendance()
            return True
        except Exception as e:
            print(f"ERROR: Exception during clear_attendance for {self.IP}: {e}")
            return False


    # --- user queries via pyzk ---
    def get_all_users(self) -> Optional[List[dict]]:
        """Return list of user dicts or None on failure (pyzk required)."""
        if not HAS_PYZK or not self.is_connected or self.zk is None:
            print("get_all_users: pyzk not available or not connected.")
            return None
        user_list = []
        try:
            users = self.zk.get_users()
            for user in users:
                privilege = 'User'
                try:
                    # Note: const is imported conditionally if HAS_PYZK is True
                    if user.privilege == const.USER_ADMIN:
                        privilege = 'Admin'
                except Exception:
                    pass
                user_data = {
                    'uid': getattr(user, 'uid', None),
                    'user_id': getattr(user, 'user_id', None),
                    'name': getattr(user, 'name', None),
                    'privilege': privilege,
                    
                    'group_id': getattr(user, 'group_id', None),

                }
                # optional enabled/status fields
                if hasattr(user, 'is_active'):
                    user_data['enabled'] = getattr(user, 'is_active')
                elif hasattr(user, 'status'):
                    user_data['status_code'] = getattr(user, 'status')
                user_list.append(user_data)
            return user_list
        except Exception as e:
            print(f"ERROR: Exception during get_all_users: {e}")
            return None

    def get_user_by_id(self, user_id: int) -> Optional[dict]:
        """Return one user's dict by enroll id, or None."""
        if not HAS_PYZK:
            print("get_user_by_id: pyzk not installed.")
            return None
        if not self.is_connected:
            print("get_user_by_id: not connected.")
            return None
        all_users = self.get_all_users()
        if all_users is None:
            return None
        target = str(user_id)
        for user in all_users:
            current_user_id = user.get('user_id')
            if current_user_id is not None and str(current_user_id) == target:
                return user
        return None

    # def set_user_group(self, user_id: str, new_group: str) -> bool:
    #     """
    #     Changes a user's (group ID) on the device.
    #     Requires pyzk and connection.
    #     """
    #     if not HAS_PYZK or not self.is_connected or self.zk is None:
    #         print("set_user_group: pyzk not available or not connected.")
    #         return False
    
    #     try:
    #         # 1. Fetch all users to find the target user object
    #         users = self.zk.get_users()
    #         target_user = None
    #         target_user_id_str = str(user_id)
    
    #         for user in users:
    #             current_user_id = getattr(user, 'user_id', None)
    #             if current_user_id is not None and str(current_user_id) == target_user_id_str:
    #                 target_user = user
    #                 break
    
    #         if target_user is None:
    #             print(f"Error: User ID {user_id} not found on device {self.IP}.")
    #             return False
    
    #         # Get current group for comparison
    #         current_group = getattr(target_user, 'group_id', 0)
            
    #         # Convert current_group to int for comparison if it's a string
    #         # if isinstance(current_group, str) and current_group.isdigit():
    #         #     current_group_int = int(current_group)
    #         # else:
    #         #     current_group_int = current_group
    
    #         # Check if change is necessary
    #         if current_group == new_group:
    #             print(f"User ID {user_id} is already in group {new_group}. No change needed.")
    #             return True
    
    #         print(f"DEBUG: Before modification - user_id: {getattr(target_user, 'user_id')} (type: {type(getattr(target_user, 'user_id'))}), group_id: {getattr(target_user, 'group_id')} (type: {type(getattr(target_user, 'group_id'))})")
    
    #         # 2. Prepare the user object with proper string types for pyzk
    #         # The pyzk library expects strings for group_id and user_id (they call .encode() on them)
    #         setattr(target_user, 'group_id', str(new_group))
            
    #         # Ensure other required fields are strings
    #         # for attr in ['user_id']:
    #         #     val = getattr(target_user, attr, None)
    #         #     if val is not None and not isinstance(val, str):
    #         #         setattr(target_user, attr, str(val))
    
    #         # Handle None values
    #         if getattr(target_user, 'group_id', None) is None:
    #             setattr(target_user, 'group_id', "0")
    
    #         print(f"DEBUG: After modification - user_id: {getattr(target_user, 'user_id')} (type: {type(getattr(target_user, 'user_id'))}), group_id: {getattr(target_user, 'group_id')} (type: {type(getattr(target_user, 'group_id'))})")
    #         for attr, _ in target_user.__dict__.items():
    #             print(f"target_user attribute: {attr} = {getattr(target_user, attr)} (type: {type(getattr(target_user, attr))})")
    #         # print("target user:", target_user)
    #         # 3. Write the modified user object back to the device
    #         self.zk.set_user(target_user)
    
    #         print(f"Successfully changed user ID {user_id}'s group from {current_group} to {new_group}.")
    #         return True
    
    #     except Exception as e:
    #         print(f"ERROR: Exception during set_user_group for {self.IP}: {e}")
    #         import traceback
    #         traceback.print_exc()
    #         return False
    
    
    def set_user_group(self, user_id: int, new_group: int) -> bool:
        """
        Changes a user's group ID on the device.
        Requires pyzk and connection.
        """
        if not HAS_PYZK or not self.is_connected or self.zk is None:
            print("set_user_group: pyzk not available or not connected.")
            return False

        try:
            # 1. Fetch all users to find the target user object
            users = self.zk.get_users()
            target_user = None
            target_user_id_str = str(user_id)

            for user in users:
                current_user_id = getattr(user, 'user_id', None)
                if current_user_id is not None and str(current_user_id) == target_user_id_str:
                    target_user = user
                    break

            if target_user is None:
                print(f"Error: User ID {user_id} not found on device {self.IP}.")
                return False

            current_group = getattr(target_user, 'group_id', 0)

            # Check if change is necessary
            if str(current_group) == str(new_group):
                print(f"User ID {user_id} is already in group {new_group}. No change needed.")
                return True

            print(f"DEBUG: Changing user {user_id} from group {current_group} to {new_group}")

            # 2. Use the direct parameter approach to update the user with the new group
            success = self.zk.set_user(
                uid=target_user.uid,
                name=target_user.name,
                privilege=target_user.privilege,
                password=target_user.password,
                group_id=str(new_group), 
                user_id=target_user.user_id,
                card=target_user.card
            )

            if success:
                print(f"Successfully changed user ID {user_id}'s group from {current_group} to {new_group}.")
            else:
                print(f"Failed to change user ID {user_id}'s group.")

            return success

        except Exception as e:
            print(f"ERROR: Exception during set_user_group for {self.IP}: {e}")
            import traceback
            traceback.print_exc()
            return False
        
        
    def test_set_user(self):
        """Test if set_user works with a simple case"""
        try:
            # Try to update a user with minimal changes
            users = self.zk.get_users()
            if not users:
                print("No users found to test with")
                return False

            test_user = users[0]
            print(f"Testing with user: {test_user.user_id}")

            # Try to set the same user with the same data
            success = self.zk.set_user(
                uid=test_user.uid,
                name=test_user.name,
                privilege=test_user.privilege,
                password=test_user.password,
                group_id=test_user.group_id,
                user_id=test_user.user_id,
                card=test_user.card
            )

            print(f"Test set_user result: {success}")
            return success

        except Exception as e:
            print(f"Test set_user failed: {e}")
            return False
    
    # --- helper that tries to extract device metadata through pyzk if possible ---
    @staticmethod
    def _probe_device_with_pyzk(ip: str, port: int, timeout: int) -> Optional[Tuple[str, str, int]]:
        """
        Try to connect with pyzk and extract device name, firmware and attendance/user count.
        Returns (device_name, fw_version, attendance_count) or None on failure.
        """
        if not HAS_PYZK:
            return None

        tmp_client = ZKReaderClient(ip, port=port, timeout=timeout)
        # Note: Must use a custom connect() implementation that returns bool/handles MockZK
        if not tmp_client.connect():
            tmp_client.disconnect()
            return None

        device_name = "N/A"
        fw_version = "N/A"
        attendance_count = 0

        try:
            zkobj = tmp_client.zk

            # Common attributes and callables to try for device name and version
            possible_name_attrs = ['get_device_name', 'device_name', 'get_device_sn', 'serialnumber']
            possible_fw_attrs = ['get_firmware_version', 'fw_version', 'version', 'get_platform']

            # Helper function to safely retrieve value from attribute or method
            def _get_attr(obj: Any, attrs: List[str]) -> Optional[str]:
                for attr in attrs:
                    val = getattr(obj, attr, None)
                    if callable(val):
                        try:
                            result = val()
                            if result:
                                return str(result)
                        except Exception:
                            continue
                    elif val:
                        return str(val)
                return None

            name_result = _get_attr(zkobj, possible_name_attrs)
            if name_result:
                device_name = name_result

            fw_result = _get_attr(zkobj, possible_fw_attrs)
            if fw_result:
                fw_version = fw_result

            # attendance/user count: attempt using get_all_users
            users = tmp_client.get_all_users()
            if users is not None:
                attendance_count = len(users)
        except Exception:
            # any unexpected errors during probing -> ignore
            pass
        finally:
            tmp_client.disconnect()

        return (device_name, fw_version, attendance_count)

    # --- network discovery helpers (merged into class as classmethods) ---
    @classmethod
    def check_device(cls, ip: str, port: int = TARGET_PORT, timeout: float = TIMEOUT) -> DeviceInfo:
        """
        Check if target port is open and - if possible - perform a ZK handshake.
        Returns DeviceInfo instance.
        """
        # 1) quick TCP connect to target port
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            # connect_ex returns 0 on success
            result = s.connect_ex((ip, port))
            s.close()

            if result == 0:
                # Port open - try pyzk probe first
                # Note: timeout must be integer for ZKReaderClient init inside probe
                zk_info = cls._probe_device_with_pyzk(ip, port, int(timeout * 2 + 1))
                
                if zk_info:
                    name, version, count = zk_info
                    # If pyzk connected and got info, it's a confirmed ZK device
                    return DeviceInfo(ip, "ZK Device", name, version, count)
                
                # If pyzk failed or is missing, fall back to mock
                mock = _mock_zk_device_query(ip)
                if mock:
                    name, version, count = mock
                    # State indicates mock data for clarity
                    return DeviceInfo(ip, "ZK Device (mock)", name, version, count)
                else:
                    return DeviceInfo(ip, "Open Port/Unknown Device", "N/A", "N/A", 0)
            else:
                return DeviceInfo(ip, "Offline", "N/A", "N/A", 0)
        except socket.gaierror:
            return DeviceInfo(ip, "Error: Invalid IP", "N/A", "N/A", 0)
        except Exception as e:
            return DeviceInfo(ip, f"Error: {str(e)}", "N/A", "N/A", 0)

    @classmethod
    def scan_network(
        cls,
        ip_range_cidr: str,
        port: int = TARGET_PORT,
        timeout: float = TIMEOUT,
        max_workers: int = MAX_WORKERS,
    ) -> List[DeviceInfo]:
        """
        Concurrently scan an IP network range and return DeviceInfo objects.
        """
        print(f"Starting network scan for ZK devices on port {port} in range: {ip_range_cidr}...")
        start_time = time.time()
        results: List[DeviceInfo] = []

        try:
            network = ipaddress.ip_network(ip_range_cidr, strict=False)
            ip_addresses = [str(ip) for ip in network.hosts()]
            if not ip_addresses:
                print("Provided CIDR has no usable hosts.")
                return []

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = [executor.submit(cls.check_device, ip, port, timeout) for ip in ip_addresses]
                for f in futures:
                    results.append(f.result())

        except ValueError as e:
            print(f"Error parsing IP range: {e}")
            return []

        end_time = time.time()
        print(f"Scan complete in {end_time - start_time:.2f} seconds.")
        return results


# If used as script for quick testing
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Quick scan helper (uses ZKReaderClient.scan_network)")
    parser.add_argument("cidr", help="CIDR range to scan (e.g., 192.168.1.0/24)")
    args = parser.parse_args()
    found = ZKReaderClient.scan_network(args.cidr)
    # Filter to show ZK devices or errors
    table = [d.to_list() for d in found if d.state.startswith("ZK") or "Error" in d.state]
    if table:
        print(tabulate(table, headers=["IP", "State", "Device Name", "FW", "Attendance"], tablefmt="fancy_grid"))
    else:
        print("No ZK devices or errors found.")