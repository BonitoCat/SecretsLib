using System;
using System.Runtime.InteropServices;
using System.Text;

namespace SecretsLib.Platforms
{
    internal static class LinuxSecretsManager
    {
        // Native layout of libsecret's SecretSchema (secret-schema.h):
        //   const gchar *name; SecretSchemaFlags flags; SecretSchemaAttribute attributes[32];
        //   gint reserved; gpointer reserved1..reserved7;
        // The trailing reserved fields must exist and be zero: libsecret treats a schema with
        // reserved > 0 as heap-allocated and will ref/unref (and eventually g_free) it.
        private const int SchemaAttributeCount = 32;
        private static readonly int PtrSize = IntPtr.Size;
        private static readonly int SchemaFlagsOffset = PtrSize;
        private static readonly int SchemaAttributeSize = Align(PtrSize + sizeof(int), PtrSize);
        private static readonly int SchemaAttributesOffset = Align(PtrSize + sizeof(int), PtrSize);
        private static readonly int SchemaReservedOffset = SchemaAttributesOffset + SchemaAttributeCount * SchemaAttributeSize;
        private static readonly int SchemaReserved1Offset = Align(SchemaReservedOffset + sizeof(int), PtrSize);
        private static readonly int SchemaSize = SchemaReserved1Offset + 7 * PtrSize;

        [StructLayout(LayoutKind.Sequential)]
        private struct GError
        {
            public uint Domain;
            public int Code;
            public IntPtr Message;
        }

        private const string LibSecret = "libsecret-1.so.0";
        private const string LibGlib = "libglib-2.0.so.0";

        internal static string SchemaName = "com.secretslib.secret";
        private const string AttrKey = "key";

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern bool secret_password_storev_sync(
            IntPtr schema,
            IntPtr attributes,
            IntPtr collection,
            string label,
            string password,
            IntPtr cancellable,
            out IntPtr error);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr secret_password_lookupv_sync(
            IntPtr schema,
            IntPtr attributes,
            IntPtr cancellable,
            out IntPtr error);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern bool secret_password_clearv_sync(
            IntPtr schema,
            IntPtr attributes,
            IntPtr cancellable,
            out IntPtr error);

        // SecretSearchFlags: load the secrets, but without SECRET_SEARCH_UNLOCK, so no prompt is shown.
        private const int SearchAll = 1 << 1;
        private const int SearchLoadSecrets = 1 << 3;

        [StructLayout(LayoutKind.Sequential)]
        private struct GList
        {
            public IntPtr Data;
            public IntPtr Next;
            public IntPtr Previous;
        }

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr secret_password_searchv_sync(
            IntPtr schema,
            IntPtr attributes,
            int flags,
            IntPtr cancellable,
            out IntPtr error);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr secret_retrievable_retrieve_secret_sync(
            IntPtr retrievable,
            IntPtr cancellable,
            out IntPtr error);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr secret_value_get_text(IntPtr value);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern void secret_value_unref(IntPtr value);

        [DllImport(LibGlib, CallingConvention = CallingConvention.Cdecl)]
        private static extern void g_list_free(IntPtr list);

        [DllImport("libgobject-2.0.so.0", CallingConvention = CallingConvention.Cdecl)]
        private static extern void g_object_unref(IntPtr instance);

        [DllImport(LibSecret, CallingConvention = CallingConvention.Cdecl)]
        private static extern void secret_password_free(IntPtr password);

        [DllImport(LibGlib, CallingConvention = CallingConvention.Cdecl)]
        private static extern void g_error_free(IntPtr error);

        [DllImport(LibGlib, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr g_hash_table_new_full(
            IntPtr hashFunc,
            IntPtr equalFunc,
            IntPtr keyDestroyFunc,
            IntPtr valueDestroyFunc);

        [DllImport(LibGlib, CallingConvention = CallingConvention.Cdecl)]
        private static extern bool g_hash_table_insert(
            IntPtr hashTable,
            IntPtr key,
            IntPtr value);

        [DllImport(LibGlib, CallingConvention = CallingConvention.Cdecl)]
        private static extern void g_hash_table_destroy(IntPtr hashTable);

        private const string LibDl = "libdl.so.2";
        private const int RtldNow = 2;

        [DllImport(LibDl, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr dlopen(string fileName, int flags);

        [DllImport(LibDl, CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr dlsym(IntPtr handle, string symbol);

        public static void StoreSecret(string key, string secret)
        {
            IntPtr schema = BuildSchema();
            IntPtr attributes = IntPtr.Zero;

            try
            {
                attributes = BuildAttributes(key);

                bool ok = secret_password_storev_sync(
                    schema,
                    attributes,
                    IntPtr.Zero,
                    key,
                    secret,
                    IntPtr.Zero,
                    out IntPtr error);

                ThrowIfError(error, "store");

                if (!ok)
                {
                    throw new InvalidOperationException("libsecret store failed without a GError.");
                }
            }
            finally
            {
                if (attributes != IntPtr.Zero)
                {
                    g_hash_table_destroy(attributes);
                }

                FreeSchema(schema);
            }
        }

        /// <summary>Looks up a secret without ever asking the user to unlock the keyring.</summary>
        public static string? LookupSecretWithoutPrompt(string key, out bool locked)
        {
            locked = false;
            IntPtr schema = BuildSchema();
            IntPtr attributes = IntPtr.Zero;
            IntPtr items = IntPtr.Zero;

            try
            {
                attributes = BuildAttributes(key);
                items = secret_password_searchv_sync(schema, attributes, SearchAll | SearchLoadSecrets, IntPtr.Zero, out IntPtr error);
                ThrowIfError(error, "search");

                string? secret = null;
                for (IntPtr node = items; node != IntPtr.Zero;)
                {
                    GList item = Marshal.PtrToStructure<GList>(node);
                    if (secret == null)
                    {
                        // An entry whose secret cannot be read is in a locked collection.
                        IntPtr value = secret_retrievable_retrieve_secret_sync(item.Data, IntPtr.Zero, out IntPtr retrieveError);
                        if (retrieveError != IntPtr.Zero)
                        {
                            g_error_free(retrieveError);
                        }

                        if (value == IntPtr.Zero)
                        {
                            locked = true;
                        }
                        else
                        {
                            IntPtr text = secret_value_get_text(value);
                            secret = text == IntPtr.Zero ? null : PtrToStringUtf8(text);
                            secret_value_unref(value);
                        }
                    }

                    g_object_unref(item.Data);
                    node = item.Next;
                }

                locked = locked && secret == null;
                return secret;
            }
            finally
            {
                if (items != IntPtr.Zero)
                {
                    g_list_free(items);
                }

                if (attributes != IntPtr.Zero)
                {
                    g_hash_table_destroy(attributes);
                }

                FreeSchema(schema);
            }
        }

        public static string? LookupSecret(string key)
        {
            IntPtr schema = BuildSchema();
            IntPtr attributes = IntPtr.Zero;

            try
            {
                attributes = BuildAttributes(key);

                IntPtr result = secret_password_lookupv_sync(
                    schema,
                    attributes,
                    IntPtr.Zero,
                    out IntPtr error);

                ThrowIfError(error, "lookup");

                if (result == IntPtr.Zero)
                {
                    return null;
                }

                try
                {
                    return PtrToStringUtf8(result);
                }
                finally
                {
                    secret_password_free(result);
                }
            }
            finally
            {
                if (attributes != IntPtr.Zero)
                {
                    g_hash_table_destroy(attributes);
                }

                FreeSchema(schema);
            }
        }

        public static void ClearSecret(string key)
        {
            IntPtr schema = BuildSchema();
            IntPtr attributes = IntPtr.Zero;

            try
            {
                attributes = BuildAttributes(key);

                bool ok = secret_password_clearv_sync(
                    schema,
                    attributes,
                    IntPtr.Zero,
                    out IntPtr error);

                ThrowIfError(error, "clear");

                if (!ok)
                {
                    throw new InvalidOperationException("libsecret clear failed without a GError.");
                }
            }
            finally
            {
                if (attributes != IntPtr.Zero)
                {
                    g_hash_table_destroy(attributes);
                }

                FreeSchema(schema);
            }
        }

        private static IntPtr BuildSchema()
        {
            IntPtr schema = Marshal.AllocHGlobal(SchemaSize);

            for (int offset = 0; offset < SchemaSize; offset++)
            {
                Marshal.WriteByte(schema, offset, 0);
            }

            Marshal.WriteIntPtr(schema, 0, StringToUtf8HGlobal(SchemaName));
            Marshal.WriteInt32(schema, SchemaFlagsOffset, 0);

            // attributes[0] = { "key", SECRET_SCHEMA_ATTRIBUTE_STRING }; attributes[1] stays zeroed as terminator.
            Marshal.WriteIntPtr(schema, SchemaAttributesOffset, StringToUtf8HGlobal(AttrKey));
            Marshal.WriteInt32(schema, SchemaAttributesOffset + PtrSize, 0);

            return schema;
        }

        private static void FreeSchema(IntPtr schema)
        {
            if (schema == IntPtr.Zero)
            {
                return;
            }

            IntPtr name = Marshal.ReadIntPtr(schema, 0);
            if (name != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(name);
            }

            for (int i = 0; i < SchemaAttributeCount; i++)
            {
                IntPtr attributeName = Marshal.ReadIntPtr(schema, SchemaAttributesOffset + i * SchemaAttributeSize);
                if (attributeName == IntPtr.Zero)
                {
                    break;
                }

                Marshal.FreeHGlobal(attributeName);
            }

            Marshal.FreeHGlobal(schema);
        }

        private static int Align(int value, int alignment)
        {
            return (value + alignment - 1) / alignment * alignment;
        }

        private static IntPtr BuildAttributes(string key)
        {
            IntPtr table = g_hash_table_new_full(
                GlibFunctions.StrHash,
                GlibFunctions.StrEqual,
                GlibFunctions.Free,
                GlibFunctions.Free);

            if (table == IntPtr.Zero)
            {
                throw new InvalidOperationException("Failed to create GLib hash table.");
            }

            IntPtr attrNamePtr = IntPtr.Zero;
            IntPtr attrValuePtr = IntPtr.Zero;

            try
            {
                attrNamePtr = StringToUtf8HGlobal(AttrKey);
                attrValuePtr = StringToUtf8HGlobal(key);

                bool inserted = g_hash_table_insert(table, attrNamePtr, attrValuePtr);
                if (!inserted)
                {
                    throw new InvalidOperationException("Failed to insert libsecret attribute.");
                }

                attrNamePtr = IntPtr.Zero;
                attrValuePtr = IntPtr.Zero;

                return table;
            }
            catch
            {
                if (attrNamePtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(attrNamePtr);
                }

                if (attrValuePtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(attrValuePtr);
                }

                g_hash_table_destroy(table);
                throw;
            }
        }

        private static void ThrowIfError(IntPtr errorPtr, string operation)
        {
            if (errorPtr == IntPtr.Zero)
            {
                return;
            }

            try
            {
                GError error = Marshal.PtrToStructure<GError>(errorPtr);
                string message = PtrToStringUtf8(error.Message);
                
                throw new InvalidOperationException($"libsecret {operation} error: {message} (code {error.Code})");
            }
            finally
            {
                g_error_free(errorPtr);
            }
        }

        private static string PtrToStringUtf8(IntPtr ptr)
        {
            if (ptr == IntPtr.Zero)
            {
                return string.Empty;
            }

            int len = 0;
            while (Marshal.ReadByte(ptr, len) != 0)
            {
                len++;
            }

            byte[] buffer = new byte[len];
            Marshal.Copy(ptr, buffer, 0, len);
            
            return Encoding.UTF8.GetString(buffer);
        }

        private static IntPtr StringToUtf8HGlobal(string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value);
            IntPtr ptr = Marshal.AllocHGlobal(bytes.Length + 1);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            Marshal.WriteByte(ptr, bytes.Length, 0);
            
            return ptr;
        }

        // Native GLib function pointers. GLib (and libsecret's worker threads) call these directly,
        // so no managed reverse-P/Invoke thunks are involved.
        private static class GlibFunctions
        {
            internal static readonly IntPtr StrHash;
            internal static readonly IntPtr StrEqual;
            internal static readonly IntPtr Free;

            static GlibFunctions()
            {
                IntPtr glib = dlopen(LibGlib, RtldNow);
                if (glib == IntPtr.Zero)
                {
                    throw new InvalidOperationException($"Failed to load {LibGlib}.");
                }

                StrHash = Resolve(glib, "g_str_hash");
                StrEqual = Resolve(glib, "g_str_equal");
                Free = Resolve(glib, "g_free");
            }

            private static IntPtr Resolve(IntPtr library, string symbol)
            {
                IntPtr address = dlsym(library, symbol);
                if (address == IntPtr.Zero)
                {
                    throw new InvalidOperationException($"Failed to resolve {symbol} in {LibGlib}.");
                }

                return address;
            }
        }
    }
}