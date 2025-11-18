#!/usr/bin/env python3
"""
Dependency verification script for ZKTeco Group Manager
Checks if all required dependencies are properly installed.
"""

import sys
import importlib.util

def check_package(package_name, import_name=None):
    """
    Check if a package is installed and can be imported.
    
    Args:
        package_name (str): Name of the package (for pip)
        import_name (str): Name to use for import (if different from package_name)
    
    Returns:
        tuple: (is_installed: bool, version: str, error: str)
    """
    if import_name is None:
        import_name = package_name
    
    try:
        # Try to import the package
        module = importlib.import_module(import_name)
        
        # Try to get version
        version = "unknown"
        if hasattr(module, '__version__'):
            version = module.__version__
        elif hasattr(module, 'version'):
            version = module.version
        elif import_name == 'zk':
            # Special handling for pyzk which might not have version info
            version = "available"
        
        return True, version, None
        
    except ImportError as e:
        return False, None, str(e)
    except Exception as e:
        return False, None, f"Unexpected error: {str(e)}"

def main():
    """Main verification function"""
    print("🔍 ZKTeco Group Manager - Dependency Verification")
    print("=" * 50)
    
    # Required packages
    packages = [
        ("pyzk", "zk", "ZK device communication library"),
        ("tabulate", "tabulate", "Table formatting for output"),
        ("ipaddress", "ipaddress", "IP address manipulation"),
    ]
    
    all_ok = True
    results = []
    
    for package_name, import_name, description in packages:
        print(f"\n📦 Checking {package_name}...")
        print(f"   Description: {description}")
        
        installed, version, error = check_package(package_name, import_name)
        
        if installed:
            print(f"   ✅ Status: INSTALLED")
            print(f"   📋 Version: {version}")
            results.append((package_name, True, version, None))
        else:
            print(f"   ❌ Status: NOT INSTALLED")
            print(f"   💥 Error: {error}")
            results.append((package_name, False, None, error))
            all_ok = False
    
    # Check Python version
    print(f"\n🐍 Checking Python version...")
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 6):
        print(f"   ✅ Python {python_version} (>= 3.6 required)")
    else:
        print(f"   ❌ Python {python_version} (>= 3.6 required)")
        all_ok = False
    
    # Summary
    print("\n" + "=" * 50)
    print("📊 VERIFICATION SUMMARY")
    print("=" * 50)
    
    for package_name, installed, version, error in results:
        status = "✅ PASS" if installed else "❌ FAIL"
        print(f"{status} {package_name}: {version if installed else error}")
    
    if all_ok:
        print(f"\n🎉 All dependencies are properly installed!")
        print("You can now use the ZKTeco Group Manager.")
        return 0
    else:
        print(f"\n⚠️  Some dependencies are missing or have issues.")
        print("\nTo install missing dependencies, run:")
        print("pip install -r requirements.txt")
        print("\nOr install them individually:")
        for package_name, installed, _, _ in results:
            if not installed:
                print(f"pip install {package_name}")
        return 1

if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)