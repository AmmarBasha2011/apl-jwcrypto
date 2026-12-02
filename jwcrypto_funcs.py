"""مولّد تلقائياً — مكتبة jwcrypto لـ APL.

مفاتيح JWK وتوقيعات JWS.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية jwcrypto، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

JWCRYPTO_FUNCS = {
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس": "jwcrypto.tests-cookbook.Cookbook08JWETests",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_10_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_10_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_11_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_11_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_12_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_12_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_1_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_1_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_2_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_2_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_3_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_3_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_4_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_4_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_5_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_5_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_6_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_6_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_7_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_7_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_8_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_8_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWE_تيستس_تيست_5_9_ينكريبتيون": "jwcrypto.tests-cookbook.Cookbook08JWETests.test_5_9_encryption",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس": "jwcrypto.tests-cookbook.Cookbook08JWSTests",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_1_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_1_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_2_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_2_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_3_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_3_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_4_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_4_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_6_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_6_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_7_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_7_signing",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_كوكبوك_08_JWS_تيستس_تيست_4_8_سيجنينج": "jwcrypto.tests-cookbook.Cookbook08JWSTests.test_4_8_signing",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA": "jwcrypto.tests_mldsa.TestMLDSA",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_إنشاء_بري_مفاتيح_ملدسا": "jwcrypto.tests_mldsa.TestMLDSA.test_create_priKeys_mldsa",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_إنشاء_بوب_مفاتيح_ملدسا": "jwcrypto.tests_mldsa.TestMLDSA.test_create_pubKeys_mldsa",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_بوبليك_ملدسا": "jwcrypto.tests_mldsa.TestMLDSA.test_public_mldsa",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ثومبرينت_ملدسا": "jwcrypto.tests_mldsa.TestMLDSA.test_thumbprint_mldsa",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_جينيرات_AKP_مفاتيح": "jwcrypto.tests_mldsa.TestMLDSA.test_generate_AKP_keys",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_جينيرات_AKP_ميسينج_الج": "jwcrypto.tests_mldsa.TestMLDSA.test_generate_AKP_missing_alg",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_جينيرات_AKP_ينفاليد_الج": "jwcrypto.tests_mldsa.TestMLDSA.test_generate_AKP_invalid_alg",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_رفك_9964_ثومبرينتس": "jwcrypto.tests_mldsa.TestMLDSA.test_rfc9964_thumbprints",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_رفك_9964_جوس_سيجن_فيريفي": "jwcrypto.tests_mldsa.TestMLDSA.test_rfc9964_jws_sign_verify",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_رفك_9964_جوس_فيريفي": "jwcrypto.tests_mldsa.TestMLDSA.test_rfc9964_jws_verify",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_تامبيريد_سيجناتور": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_tampered_signature",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_جسون_راوندتريب": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_json_roundtrip",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_سيجنينج_اند_فيريفيكاتيون": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_signing_and_verification",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_سيد_راوندتريب": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_seed_roundtrip",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_مفتاح_ين_جوكسيت": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_key_in_jwkset",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_ملدسا_ورونج_مفتاح_نوع": "jwcrypto.tests_mldsa.TestMLDSA.test_mldsa_wrong_key_type",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_يمبورت_AKP_ميسينج_الج": "jwcrypto.tests_mldsa.TestMLDSA.test_import_AKP_missing_alg",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_يمبورت_AKP_ينفاليد_الج": "jwcrypto.tests_mldsa.TestMLDSA.test_import_AKP_invalid_alg",
    "جي_دبليو_كريبتو_تيستس_ملدسا_تيست_MLDSA_تيست_يمبورت_بيكا_ملدسا_مفاتيح": "jwcrypto.tests_mldsa.TestMLDSA.test_import_pyca_mldsa_keys",
    "جي_دبليو_كريبتو_جو_JWE": "jwcrypto.jwe.JWE",
    "جي_دبليو_كريبتو_جو_JWE_أضف_ريسيبينت": "jwcrypto.jwe.JWE.add_recipient",
    "جي_دبليو_كريبتو_جو_JWE_ديسيرياليز": "jwcrypto.jwe.JWE.deserialize",
    "جي_دبليو_كريبتو_جو_JWE_ديكريبت": "jwcrypto.jwe.JWE.decrypt",
    "جي_دبليو_كريبتو_جو_JWE_سيرياليز": "jwcrypto.jwe.JWE.serialize",
    "جي_دبليو_كريبتو_جو_JWE_فروم_جوس_توكين": "jwcrypto.jwe.JWE.from_jose_token",
    "جي_دبليو_كريبتو_جوا_JWA": "jwcrypto.jwa.JWA",
    "جي_دبليو_كريبتو_جوا_JWA_الجوريثم": "jwcrypto.jwa.JWAAlgorithm",
    "جي_دبليو_كريبتو_جوا_JWA_سيجنينج_الج": "jwcrypto.jwa.JWA.signing_alg",
    "جي_دبليو_كريبتو_جوا_JWA_كيمجمت_الج": "jwcrypto.jwa.JWA.keymgmt_alg",
    "جي_دبليو_كريبتو_جوا_JWA_ينستانتيات_الج": "jwcrypto.jwa.JWA.instantiate_alg",
    "جي_دبليو_كريبتو_جوا_JWA_ينكريبتيون_الج": "jwcrypto.jwa.JWA.encryption_alg",
    "جي_دبليو_كريبتو_جوت_JWT": "jwcrypto.jwt.JWT",
    "جي_دبليو_كريبتو_جوت_JWT_ديسيرياليز": "jwcrypto.jwt.JWT.deserialize",
    "جي_دبليو_كريبتو_جوت_JWT_سيرياليز": "jwcrypto.jwt.JWT.serialize",
    "جي_دبليو_كريبتو_جوت_JWT_فاليدات": "jwcrypto.jwt.JWT.validate",
    "جي_دبليو_كريبتو_جوت_JWT_فروم_جوس_توكين": "jwcrypto.jwt.JWT.from_jose_token",
    "جي_دبليو_كريبتو_جوت_JWT_ماك_سيجنيد_توكين": "jwcrypto.jwt.JWT.make_signed_token",
    "جي_دبليو_كريبتو_جوت_JWT_ماك_ينكريبتيد_توكين": "jwcrypto.jwt.JWT.make_encrypted_token",
    "جي_دبليو_كريبتو_جوت_JWT_منتهي": "jwcrypto.jwt.JWTExpired",
    "جي_دبليو_كريبتو_جوت_JWT_ميسينج_كليم": "jwcrypto.jwt.JWTMissingClaim",
    "جي_دبليو_كريبتو_جوت_JWT_ميسينج_مفتاح": "jwcrypto.jwt.JWTMissingKey",
    "جي_دبليو_كريبتو_جوت_JWT_ميسينج_مفتاح_ID": "jwcrypto.jwt.JWTMissingKeyID",
    "جي_دبليو_كريبتو_جوت_JWT_نوت_يت_فاليد": "jwcrypto.jwt.JWTNotYetValid",
    "جي_دبليو_كريبتو_جوت_JWT_نورم_تيب": "jwcrypto.jwt.JWT.norm_typ",
    "جي_دبليو_كريبتو_جوت_JWT_ينفاليد_كليم_فورمات": "jwcrypto.jwt.JWTInvalidClaimFormat",
    "جي_دبليو_كريبتو_جوت_JWT_ينفاليد_كليم_قيمة": "jwcrypto.jwt.JWTInvalidClaimValue",
    "جي_دبليو_كريبتو_جوس_JWS": "jwcrypto.jws.JWS",
    "جي_دبليو_كريبتو_جوس_JWS_أضف_سيجناتور": "jwcrypto.jws.JWS.add_signature",
    "جي_دبليو_كريبتو_جوس_JWS_ديتاتش_بيلود": "jwcrypto.jws.JWS.detach_payload",
    "جي_دبليو_كريبتو_جوس_JWS_ديسيرياليز": "jwcrypto.jws.JWS.deserialize",
    "جي_دبليو_كريبتو_جوس_JWS_سيرياليز": "jwcrypto.jws.JWS.serialize",
    "جي_دبليو_كريبتو_جوس_JWS_فروم_جوس_توكين": "jwcrypto.jws.JWS.from_jose_token",
    "جي_دبليو_كريبتو_جوس_JWS_فيريفي": "jwcrypto.jws.JWS.verify",
    "جي_دبليو_كريبتو_جوس_JWS_كور": "jwcrypto.jws.JWSCore",
    "جي_دبليو_كريبتو_جوس_JWS_كور_سيجن": "jwcrypto.jws.JWSCore.sign",
    "جي_دبليو_كريبتو_جوس_JWS_كور_فيريفي": "jwcrypto.jws.JWSCore.verify",
    "جي_دبليو_كريبتو_جوس_ينفاليد_JWS_سيجناتور": "jwcrypto.jws.InvalidJWSSignature",
    "جي_دبليو_كريبتو_جوس_ينفاليد_JWS_وبجيكت": "jwcrypto.jws.InvalidJWSObject",
    "جي_دبليو_كريبتو_جوس_ينفاليد_JWS_وبيراتيون": "jwcrypto.jws.InvalidJWSOperation",
    "جي_دبليو_كريبتو_جوك_JWK": "jwcrypto.jwk.JWK",
    "جي_دبليو_كريبتو_جوك_JWK_بوبليك": "jwcrypto.jwk.JWK.public",
    "جي_دبليو_كريبتو_جوك_JWK_ثومبرينت": "jwcrypto.jwk.JWK.thumbprint",
    "جي_دبليو_كريبتو_جوك_JWK_ثومبرينت_وري": "jwcrypto.jwk.JWK.thumbprint_uri",
    "جي_دبليو_كريبتو_جوك_JWK_جلب_جينيرات_بارامس": "jwcrypto.jwk.JWK.get_generate_params",
    "جي_دبليو_كريبتو_جوك_JWK_جلب_كورف": "jwcrypto.jwk.JWK.get_curve",
    "جي_دبليو_كريبتو_جوك_JWK_جلب_وب_مفتاح": "jwcrypto.jwk.JWK.get_op_key",
    "جي_دبليو_كريبتو_جوك_JWK_جينيرات": "jwcrypto.jwk.JWK.generate",
    "جي_دبليو_كريبتو_جوك_JWK_جينيرات_سيميلار": "jwcrypto.jwk.JWK.generate_similar",
    "جي_دبليو_كريبتو_جوك_JWK_جينيرات_مفتاح": "jwcrypto.jwk.JWK.generate_key",
    "جي_دبليو_كريبتو_جوك_JWK_حدّث": "jwcrypto.jwk.JWK.update",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط": "jwcrypto.jwk.JWKSet",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_أضف": "jwcrypto.jwk.JWKSet.add",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_افتراضي": "jwcrypto.jwk.JWK.setdefault",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_جلب_مفاتيح": "jwcrypto.jwk.JWKSet.get_keys",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_جلب_مفتاح": "jwcrypto.jwk.JWKSet.get_key",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_حدّث": "jwcrypto.jwk.JWKSet.update",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_ضبط_افتراضي": "jwcrypto.jwk.JWKSet.setdefault",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_فروم_جسون": "jwcrypto.jwk.JWKSet.from_json",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_يكسبورت": "jwcrypto.jwk.JWKSet.export",
    "جي_دبليو_كريبتو_جوك_JWK_ضبط_يمبورت_كيسيت": "jwcrypto.jwk.JWKSet.import_keyset",
    "جي_دبليو_كريبتو_جوك_JWK_فروم_باسورد": "jwcrypto.jwk.JWK.from_password",
    "جي_دبليو_كريبتو_جوك_JWK_فروم_بيكا": "jwcrypto.jwk.JWK.from_pyca",
    "جي_دبليو_كريبتو_جوك_JWK_فروم_بيم": "jwcrypto.jwk.JWK.from_pem",
    "جي_دبليو_كريبتو_جوك_JWK_فروم_جسون": "jwcrypto.jwk.JWK.from_json",
    "جي_دبليو_كريبتو_جوك_JWK_يكسبورت": "jwcrypto.jwk.JWK.export",
    "جي_دبليو_كريبتو_جوك_JWK_يكسبورت_إلى_بيم": "jwcrypto.jwk.JWK.export_to_pem",
    "جي_دبليو_كريبتو_جوك_JWK_يكسبورت_بريفات": "jwcrypto.jwk.JWK.export_private",
    "جي_دبليو_كريبتو_جوك_JWK_يكسبورت_بوبليك": "jwcrypto.jwk.JWK.export_public",
    "جي_دبليو_كريبتو_جوك_JWK_يكسبورت_متماثل": "jwcrypto.jwk.JWK.export_symmetric",
    "جي_دبليو_كريبتو_جوك_JWK_يمبورت_فروم_بيكا": "jwcrypto.jwk.JWK.import_from_pyca",
    "جي_دبليو_كريبتو_جوك_JWK_يمبورت_فروم_بيم": "jwcrypto.jwk.JWK.import_from_pem",
    "جي_دبليو_كريبتو_جوك_JWK_يمبورت_مفتاح": "jwcrypto.jwk.JWK.import_key",
    "جي_دبليو_كريبتو_جوك_بارم_نوع": "jwcrypto.jwk.ParmType",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_AKP_الجوريثم": "jwcrypto.jwk.UnimplementedAKPAlgorithm",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_AKP_الجوريثم_جينيرات": "jwcrypto.jwk.UnimplementedAKPAlgorithm.generate",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_AKP_الجوريثم_فروم_بوبليك_بايتات": "jwcrypto.jwk.UnimplementedAKPAlgorithm.from_public_bytes",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_AKP_الجوريثم_فروم_سيد_بايتات": "jwcrypto.jwk.UnimplementedAKPAlgorithm.from_seed_bytes",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_OKP_كورف_مفتاح": "jwcrypto.jwk.UnimplementedOKPCurveKey",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_OKP_كورف_مفتاح_جينيرات": "jwcrypto.jwk.UnimplementedOKPCurveKey.generate",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_OKP_كورف_مفتاح_فروم_بريفات_بايتات": "jwcrypto.jwk.UnimplementedOKPCurveKey.from_private_bytes",
    "جي_دبليو_كريبتو_جوك_ونيمبليمينتيد_OKP_كورف_مفتاح_فروم_بوبليك_بايتات": "jwcrypto.jwk.UnimplementedOKPCurveKey.from_public_bytes",
    "جي_دبليو_كريبتو_جوك_ينفاليد_JWK_قيمة": "jwcrypto.jwk.InvalidJWKValue",
    "جي_دبليو_كريبتو_جوك_ينفاليد_JWK_نوع": "jwcrypto.jwk.InvalidJWKType",
    "جي_دبليو_كريبتو_جوك_ينفاليد_JWK_وبيراتيون": "jwcrypto.jwk.InvalidJWKOperation",
    "جي_دبليو_كريبتو_جوك_ينفاليد_JWK_وساج": "jwcrypto.jwk.InvalidJWKUsage",
    "جي_دبليو_كريبتو_كومون_JWSE_هيدير_ريجيستري": "jwcrypto.common.JWSEHeaderRegistry",
    "جي_دبليو_كريبتو_كومون_JWSE_هيدير_ريجيستري_تشيك_هيدير": "jwcrypto.common.JWSEHeaderRegistry.check_header",
    "جي_دبليو_كريبتو_كومون_JW_استثناء": "jwcrypto.common.JWException",
    "جي_دبليو_كريبتو_كومون_JW_مفتاح_نوت_فاوند": "jwcrypto.common.JWKeyNotFound",
    "جي_دبليو_كريبتو_كومون_أساس_64_ورل_ديكود": "jwcrypto.common.base64url_decode",
    "جي_دبليو_كريبتو_كومون_أساس_64_ورل_ينكود": "jwcrypto.common.base64url_encode",
    "جي_دبليو_كريبتو_كومون_تشيك_كريت": "jwcrypto.common.check_crit",
    "جي_دبليو_كريبتو_كومون_جسون_ديكود": "jwcrypto.common.json_decode",
    "جي_دبليو_كريبتو_كومون_جسون_ينكود": "jwcrypto.common.json_encode",
    "جي_دبليو_كريبتو_كومون_فاليدات_هيديرس": "jwcrypto.common.validate_headers",
    "جي_دبليو_كريبتو_كومون_ميرج_اند_تشيك_هيديرس": "jwcrypto.common.merge_and_check_headers",
    "جي_دبليو_كريبتو_كومون_ميرج_هيديرس": "jwcrypto.common.merge_headers",
    "جي_دبليو_كريبتو_كومون_ينفاليد_CE_مفتاح_طول": "jwcrypto.common.InvalidCEKeyLength",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWA_الجوريثم": "jwcrypto.common.InvalidJWAAlgorithm",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWE_بيانات": "jwcrypto.common.InvalidJWEData",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWE_مفتاح_طول": "jwcrypto.common.InvalidJWEKeyLength",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWE_مفتاح_نوع": "jwcrypto.common.InvalidJWEKeyType",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWE_وبيراتيون": "jwcrypto.common.InvalidJWEOperation",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWSE_ريج_وبيراتيون": "jwcrypto.common.InvalidJWSERegOperation",
    "جي_دبليو_كريبتو_كومون_ينفاليد_JWSE_هيدير": "jwcrypto.common.InvalidJWSEHeader",
}

JWCRYPTO_CONSTS = {
    "جي_دبليو_كريبتو_تيستس_كوكبوك_AAD_5_10_1": "jwcrypto.tests-cookbook.AAD_5_10_1",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_10_2": "jwcrypto.tests-cookbook.JWE_IV_5_10_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_11_2": "jwcrypto.tests-cookbook.JWE_IV_5_11_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_12_2": "jwcrypto.tests-cookbook.JWE_IV_5_12_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_1_2": "jwcrypto.tests-cookbook.JWE_IV_5_1_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_2_2": "jwcrypto.tests-cookbook.JWE_IV_5_2_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_3_2": "jwcrypto.tests-cookbook.JWE_IV_5_3_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_4_2": "jwcrypto.tests-cookbook.JWE_IV_5_4_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_5_2": "jwcrypto.tests-cookbook.JWE_IV_5_5_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_6_2": "jwcrypto.tests-cookbook.JWE_IV_5_6_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_7_2": "jwcrypto.tests-cookbook.JWE_IV_5_7_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_8_2": "jwcrypto.tests-cookbook.JWE_IV_5_8_2",
    "جي_دبليو_كريبتو_تيستس_كوكبوك_JWE_IV_5_9_2": "jwcrypto.tests-cookbook.JWE_IV_5_9_2",
}

IMPORT_MODULES = ['jwcrypto', 'jwcrypto.common', 'jwcrypto.jwa', 'jwcrypto.jwe', 'jwcrypto.jwk', 'jwcrypto.jws', 'jwcrypto.jwt', 'jwcrypto.tests-cookbook', 'jwcrypto.tests_mldsa']
IMPORT_CHECK = r"(?<![\w.])(?:jwcrypto)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

JWCRYPTO_HELP = [
    "# jwcrypto - مفاتيح JWK وتوقيعات JWS",
]

_JWCRYPTO_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _jwcrypto_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in JWCRYPTO_CONSTS:
        return JWCRYPTO_CONSTS[word]
    if word in JWCRYPTO_FUNCS:
        return JWCRYPTO_FUNCS[word] + (open_paren or "")
    return match.group(0)


def JWCRYPTO_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _JWCRYPTO_TOKEN.sub(_jwcrypto_replace, text)
