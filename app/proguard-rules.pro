# ScanSettings.Builder.setScanType / SCAN_TYPE_PASSIVE and BluetoothDevice.getAddressType are
# looked up by reflection, but they live in the framework (android.jar), which R8 never renames.
