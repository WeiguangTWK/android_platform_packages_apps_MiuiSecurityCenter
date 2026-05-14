/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.miui.securitycenter;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Slog;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

import org.json.JSONException;
import org.json.JSONObject;

public class SafetyDetectService extends Service {
    private static final String TAG = "SafetyDetectService";

    private static final String SERVER_DESCRIPTOR =
            "com.xiaomi.security.xsof.IMiSafetyDetectServer";
    private static final String CALLBACK_DESCRIPTOR =
            "com.xiaomi.security.xsof.IMiSafetyDetectCallback";

    private static final int TRANSACTION_GET_TRUST_DEVICE_STATUS = 1;
    private static final int TRANSACTION_GET_RISK_APPS = 2;
    private static final int TRANSACTION_GET_SIMULATED_TOUCH_RESULT = 3;
    private static final int TRANSACTION_CALLBACK_RESULT = 1;

    private static final int CODE_AUTH_SUCCESS = 1010;

    private final Binder mBinder = new SafetyDetectBinder();

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    private final class SafetyDetectBinder extends Binder implements IInterface {
        SafetyDetectBinder() {
            attachInterface(this, SERVER_DESCRIPTOR);
        }

        @Override
        public IBinder asBinder() {
            return this;
        }

        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code == INTERFACE_TRANSACTION) {
                reply.writeString(SERVER_DESCRIPTOR);
                return true;
            }

            if (code >= TRANSACTION_GET_TRUST_DEVICE_STATUS
                    && code <= TRANSACTION_GET_SIMULATED_TOUCH_RESULT) {
                data.enforceInterface(SERVER_DESCRIPTOR);
            }

            switch (code) {
                case TRANSACTION_GET_TRUST_DEVICE_STATUS: {
                    final String appInfoJson = data.readString();
                    final String challenge = data.readString();
                    final int dataType = data.readInt();
                    final IBinder callback = data.readStrongBinder();
                    handleTrustDeviceStatus(appInfoJson, challenge, dataType, callback);
                    reply.writeNoException();
                    return true;
                }
                case TRANSACTION_GET_RISK_APPS: {
                    final String appInfoJson = data.readString();
                    final IBinder callback = data.readStrongBinder();
                    handleRiskApps(appInfoJson, callback);
                    reply.writeNoException();
                    return true;
                }
                case TRANSACTION_GET_SIMULATED_TOUCH_RESULT: {
                    final String appInfoJson = data.readString();
                    final long timeInterval = data.readLong();
                    final IBinder callback = data.readStrongBinder();
                    handleSimulatedTouchResult(appInfoJson, timeInterval, callback);
                    reply.writeNoException();
                    return true;
                }
                default:
                    return super.onTransact(code, data, reply, flags);
            }
        }

        private void handleTrustDeviceStatus(String appInfoJson, String challenge,
                int dataType, IBinder callback) throws RemoteException {
            final CallerPackageInfo callerPackageInfo =
                    resolveCallerPackageInfo(appInfoJson);
            final String dataJson = buildTrustDeviceDataJson(callerPackageInfo, challenge);
            final String response = "{\"data\":" + dataJson
                    + ",\"authenticity\":{\"hash\":\"" + sha256LowerHex(dataJson)
                    + "\",\"token\":\"\"}}";
            Slog.d(TAG, "Trust device status requested, challenge=" + challenge
                    + " dataType=" + dataType + " appInfo=" + appInfoJson);
            sendCallback(callback, response, CODE_AUTH_SUCCESS);
        }

        private void handleRiskApps(String appInfoJson, IBinder callback)
                throws RemoteException {
            Slog.d(TAG, "Risk apps requested, appInfo=" + appInfoJson);
            sendCallback(callback, "[]", CODE_AUTH_SUCCESS);
        }

        private void handleSimulatedTouchResult(String appInfoJson, long timeInterval,
                IBinder callback) throws RemoteException {
            Slog.d(TAG, "Simulated touch requested, timeInterval=" + timeInterval
                    + " appInfo=" + appInfoJson);
            sendCallback(callback, "{\"result\":false}", CODE_AUTH_SUCCESS);
        }

        private void sendCallback(IBinder callback, String result, int code)
                throws RemoteException {
            if (callback == null) {
                return;
            }

            final Parcel data = Parcel.obtain();
            final Parcel reply = Parcel.obtain();
            try {
                data.writeInterfaceToken(CALLBACK_DESCRIPTOR);
                data.writeString(result);
                data.writeInt(code);
                callback.transact(TRANSACTION_CALLBACK_RESULT, data, reply, 0);
                reply.readException();
            } finally {
                reply.recycle();
                data.recycle();
            }
        }

        private CallerPackageInfo resolveCallerPackageInfo(String appInfoJson) {
            final int callingUid = Binder.getCallingUid();
            final PackageManager packageManager = getPackageManager();
            final String[] packagesForUid = packageManager.getPackagesForUid(callingUid);
            if (packagesForUid == null || packagesForUid.length == 0) {
                Slog.e(TAG, "No packages found for calling uid " + callingUid);
                return new CallerPackageInfo("", "", "");
            }

            final String requestedPackage = parseRequestedPackageName(appInfoJson);
            final String packageName = selectPackageNameForUid(
                    callingUid, requestedPackage, packagesForUid);
            if (packageName == null) {
                return new CallerPackageInfo("", "", "");
            }

            try {
                final PackageInfo packageInfo = packageManager.getPackageInfo(
                        packageName, PackageManager.GET_SIGNING_CERTIFICATES);
                final long versionCode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                        ? packageInfo.getLongVersionCode() : packageInfo.versionCode;
                if (packageInfo.signingInfo == null) {
                    Slog.e(TAG, "No signing info for package " + packageName);
                    return new CallerPackageInfo(packageName, Long.toString(versionCode), "");
                }

                final Signature[] signatures = packageInfo.signingInfo.getApkContentsSigners();
                if (signatures == null || signatures.length == 0) {
                    Slog.e(TAG, "No APK content signers for package " + packageName);
                    return new CallerPackageInfo(packageName, Long.toString(versionCode), "");
                }

                return new CallerPackageInfo(packageName, Long.toString(versionCode),
                        sha256LowerHex(signatures[0].toByteArray()));
            } catch (PackageManager.NameNotFoundException e) {
                Slog.e(TAG, "Unable to resolve package info for " + packageName, e);
                return new CallerPackageInfo("", "", "");
            } catch (RuntimeException e) {
                Slog.e(TAG, "Unexpected error while resolving certificate for " + packageName, e);
                return new CallerPackageInfo("", "", "");
            }
        }

        private String parseRequestedPackageName(String appInfoJson) {
            if (appInfoJson == null || appInfoJson.isEmpty()) {
                Slog.e(TAG, "appInfoJson is empty while resolving caller package");
                return null;
            }

            try {
                final JSONObject appInfo = new JSONObject(appInfoJson);
                String packageName = appInfo.optString("packageName", null);
                if (packageName == null || packageName.isEmpty()) {
                    packageName = appInfo.optString("package_name", null);
                }
                if (packageName == null || packageName.isEmpty()) {
                    Slog.e(TAG, "packageName/package_name missing in appInfoJson: " + appInfoJson);
                    return null;
                }
                return packageName;
            } catch (JSONException e) {
                Slog.e(TAG, "Failed to parse appInfoJson: " + appInfoJson, e);
                return null;
            }
        }

        private String selectPackageNameForUid(int callingUid, String requestedPackage,
                String[] packagesForUid) {
            if (packagesForUid.length == 1) {
                return packagesForUid[0];
            }

            if (requestedPackage == null) {
                Slog.e(TAG, "Multiple packages for uid " + callingUid
                        + " but appInfoJson did not provide a package name: "
                        + Arrays.toString(packagesForUid));
                return null;
            }

            for (String packageName : packagesForUid) {
                if (requestedPackage.equals(packageName)) {
                    return packageName;
                }
            }

            Slog.e(TAG, "Requested package " + requestedPackage + " does not belong to uid "
                    + callingUid + ": " + Arrays.toString(packagesForUid));
            return null;
        }

        private String buildTrustDeviceDataJson(CallerPackageInfo callerPackageInfo,
                String challenge) {
            return "{"
                    + "\"package_name\":\"" + escapeJson(callerPackageInfo.packageName) + "\","
                    + "\"version_code\":\"" + escapeJson(callerPackageInfo.versionCode) + "\","
                    + "\"certificate_sha256\":\""
                    + escapeJson(callerPackageInfo.certificateSha256) + "\","
                    + "\"root_l1\":\"noroot\","
                    + "\"selinux_l1\":\"enforcing\","
                    + "\"fr_counter_l1\":\"0\","
                    + "\"unlock_l1\":\"locked\","
                    + "\"unlock_l2\":\"locked\","
                    + "\"challenge\":\"" + escapeJson(challenge) + "\""
                    + "}";
        }

        private String sha256LowerHex(String input) {
            try {
                final MessageDigest digest = MessageDigest.getInstance("SHA-256");
                final byte[] hashed = digest.digest(input.getBytes(StandardCharsets.UTF_8));
                final StringBuilder builder = new StringBuilder(hashed.length * 2);
                for (byte value : hashed) {
                    builder.append(Character.forDigit((value >> 4) & 0xF, 16));
                    builder.append(Character.forDigit(value & 0xF, 16));
                }
                return builder.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 not available", e);
            }
        }

        private String sha256LowerHex(byte[] input) {
            try {
                final MessageDigest digest = MessageDigest.getInstance("SHA-256");
                final byte[] hashed = digest.digest(input);
                final StringBuilder builder = new StringBuilder(hashed.length * 2);
                for (byte value : hashed) {
                    builder.append(Character.forDigit((value >> 4) & 0xF, 16));
                    builder.append(Character.forDigit(value & 0xF, 16));
                }
                return builder.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 not available", e);
            }
        }

        private String escapeJson(String value) {
            if (value == null) {
                return "";
            }
            return value.replace("\\", "\\\\").replace("\"", "\\\"");
        }

        private final class CallerPackageInfo {
            private final String packageName;
            private final String versionCode;
            private final String certificateSha256;

            CallerPackageInfo(String packageName, String versionCode, String certificateSha256) {
                this.packageName = packageName;
                this.versionCode = versionCode;
                this.certificateSha256 = certificateSha256;
            }
        }
    }
}
