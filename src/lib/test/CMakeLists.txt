project(p11test)

set(INCLUDE_DIRS ${PROJECT_SOURCE_DIR}
                 ${PROJECT_SOURCE_DIR}/..
                 ${PROJECT_SOURCE_DIR}/../common
                 ${PROJECT_SOURCE_DIR}/../pkcs11
                 ${CPPUNIT_INCLUDES}
                 )
if (WIN32)
    set(INCLUDE_DIRS ${INCLUDE_DIRS} ${PROJECT_SOURCE_DIR}/../win32)
endif (WIN32)

set(SOURCES p11test.cpp
            SymmetricAlgorithmTests.cpp
            DigestTests.cpp
            InitTests.cpp
            InfoTests.cpp
            RandomTests.cpp
            SessionTests.cpp
            TokenTests.cpp
            UserTests.cpp
            ObjectTests.cpp
            DeriveTests.cpp
            SignVerifyTests.cpp
            AsymEncryptDecryptTests.cpp
            AsymWrapUnwrapTests.cpp
            BehaviourRingTests.cpp
            AcvpSlhDsaTests.cpp
            AcvpEcKeyVerTests.cpp
            AcvpEcdsaExplicitKTests.cpp
            OptionalRandomInputTests.cpp
            MlKemInputCheckTests.cpp
            KmacParamsTests.cpp
            HmacMinKeySizeTests.cpp
            MechanismInfoEcAdvertisementTests.cpp
            EcParamsErrorTests.cpp
            NegativeRuleProbesTests.cpp
            Pbkdf2PolicyTests.cpp
            ErrorPathTests.cpp
            TestsBase.cpp
            TestsNoPINInitBase.cpp
            ../common/log.cpp
            ../common/osmutex.cpp
            )
# Classic McEliece tests need the Rust-backed engine (WITH_MCELIECE_RUST).
if(WITH_MCELIECE_RUST)
    list(APPEND SOURCES ClassicMcElieceTests.cpp)
endif()
add_executable(${PROJECT_NAME} ${SOURCES})
			
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    target_sources(${PROJECT_NAME} PRIVATE
                   ${PROJECT_SOURCE_DIR}/../win32/setenv.cpp
                   ${PROJECT_SOURCE_DIR}/../win32/syslog.cpp)
    list(APPEND COMPILE_OPTIONS "/DCRYPTOKI_STATIC")
else()
    target_sources(${PROJECT_NAME} PRIVATE "ForkTests.cpp")
    set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS -pthread)
endif()

include_directories(${INCLUDE_DIRS})


target_link_libraries(${PROJECT_NAME} softhsmv3-static ${SQLITE3_LIBS} ${CPPUNIT_LIBRARIES})

target_compile_options(${PROJECT_NAME} PRIVATE ${COMPILE_OPTIONS})

# NIST ACVP known-answer suites (Acvp*Tests.cpp and friends) read their vector
# files straight from tests/acvp/ — the files scripts/check_acvp_provenance.py
# re-verifies against upstream — and parse them with tests/json.hpp.
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_SOURCE_DIR}/tests)
target_compile_definitions(${PROJECT_NAME} PRIVATE ACVP_VECTOR_DIR="${CMAKE_SOURCE_DIR}/tests/acvp")

add_test(NAME ${PROJECT_NAME} COMMAND ${PROJECT_NAME}
         WORKING_DIRECTORY ${PROJECT_BINARY_DIR}
         )

set(builddir ${PROJECT_BINARY_DIR})
configure_file(softhsm2.conf.in softhsm2.conf)
configure_file(softhsm2-alt.conf.in softhsm2-alt.conf)
configure_file(softhsm2-reset-on-fork.conf.in softhsm2-reset-on-fork.conf)
configure_file(softhsm2-negative-mech.conf.in softhsm2-negative-mech.conf)
configure_file(softhsm2-mech.conf.in softhsm2-mech.conf)
configure_file(tokens/dummy.in tokens/dummy)
