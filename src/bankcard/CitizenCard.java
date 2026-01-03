package bankcard;

import javacard.framework.Applet;

import javacardx.crypto.Cipher;

import javacard.framework.APDU;
import javacard.framework.ISOException;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.Signature;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacardx.apdu.ExtendedLength;
import javacard.security.CryptoException;

public class CitizenCard extends Applet implements ExtendedLength {

	private static final byte[] PIN_DEFAULT = new byte[] { (byte) '1', (byte) '2', (byte) '3', (byte) '4', (byte) '5',
			(byte) '6' };
	private static final byte PIN_RETRY = 5;

	private AESKey masterKey;
	private final AesConfig aes;

	private boolean isValidated;
	private byte retry;
	private byte tryRemaining;
	
	private static final byte[] PUK_DEFAULT = new byte[] { '1', '2', '3', '4', '5', '6', '7', '8' };
    private static final byte PUK_RETRY = 5;
    private byte pukRetry;
    private byte[] pukSalt;
    private byte[] pukHash; //  verify PUK nhanh
    
    private AESKey transientWrapKey;
    private byte[] transientWrapKeyData; // Buffer 16 bytes trong RAM
    
    // 3. Encrypted Keys (EEPROM): Lu tr lï¿½u dï¿½i
    private byte[] wrappedMasterKey;       // Bn cho User (M bng PIN)
    private byte[] backupWrappedMasterKey; // Bn cho Admin (M bng PUK)
    
    // 4. Hash PIN (EEPROM): Lu hash  so sï¿½nh verify
    private byte[] pinHash;

	// Extended APDU CDATA Length
	private short dataLen;

	// Common Card Info
	private final byte[] cardId;
	private final byte[] pin;
	private byte[] createDate;
	private byte[] expirationDate;

	// INS
	private static final byte INS_VERIFY = (byte) 0x00;
	private static final byte INS_CREATE = (byte) 0x01;
	private static final byte INS_GET = (byte) 0x02;
	private static final byte INS_UPDATE = (byte) 0x03;
	private static final byte INS_RESET_TRY_PIN = (byte) 0x10;
	private static final byte INS_RESET_PIN_BY_ADMIN = (byte) 0x11;
	
	private static final byte INS_LICENSE_SETUP   = (byte) 0x20; // Np danh sï¿½ch bng
    private static final byte INS_LICENSE_GET     = (byte) 0x21; // Ly thï¿½ng tin
    private static final byte INS_LICENSE_PENALTY = (byte) 0x22; // Tr im
    private static final byte INS_LICENSE_RESET_ONE = (byte) 0x23; // Reset 1 bng lï¿½i

    private static final byte MAX_LICENSES = 5;        // Ti a 5 bng lï¿½i
    private static final short LICENSE_MAX_SIZE = 256; // Dung lng ti a cho chui text

    // Bin lu tr (Persistent)
    private byte[] licenseInfo;       // Lu chui text gp (ï¿½ mï¿½ hï¿½a)
    private byte[] licenseScores;     // Mng lu im s: [12, 10, 0, ...]
    private byte[] licenseStatus;     // Mng trng thï¿½i: [0, 0, 1, ...] (1 = Khï¿½a)
    private byte licenseCount;        // S lng bng lï¿½i hin cï¿½
    private short licenseDataLen; // Lu  dï¿½i tht ca d liu mï¿½ hï¿½a

	// P1
	private static final byte PIN = (byte) 0x04;
	private static final byte CITIZEN_INFORMATION = (byte) 0x05;
	private static final byte SIGNATURE = (byte) 0x06;
	private static final byte FORGET_PIN = (byte) 0x0A;
	private static final byte ACTIVE_CARD = (byte) 0x0B;
	private static final byte INACTIVE_CARD = (byte) 0x0C;

	// P2
	private static final byte INFORMATION = (byte) 0x07;
	private static final byte CARD_ID = (byte) 0x0A;
	private static final byte AVATAR = (byte) 0x09;
	private static final byte TRY_REMAINING = (byte) 0x08;

	// Handle Personal Information
	private byte[] personalInformation;
	private short informationDataLength = 0;

	// Handle Avatar Image
	private short IMAGE_MAX_SIZE = (short) 15360;
	private byte[] avatar;
	private byte[] avatarBuffer;
	private short sizeAvatar = 0;

	// Signature
	private final Signature signature;
	private final byte[] signatureBuf;
	private RSAPrivateKey privateKey;
	private RSAPublicKey publicKey;

	// PBKDF2
	private PBKDF2Util pbkdf2;
	private byte[] pinSalt; // lu salt (persistent EEPROM)
	private static final short SALT_LEN = (short) 16; // 16 bytes salt
	private static final short PBKDF2_ITERATIONS = (short) 100; // dieu chinh tuy the
	private static final short PIN_DERIVED_LEN = (short) 16; // 16 bytes 

	public CitizenCard() {
        aes = new AesConfig();
        pin = new byte[16];
        cardId = new byte[12];
        createDate = new byte[10];
        retry = PIN_RETRY;
        tryRemaining = PIN_RETRY;
        pukRetry = PUK_RETRY;
        isValidated = false;

        pbkdf2 = new PBKDF2Util();
        
        // 1. Setup RAM (Transient)
        masterKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        transientWrapKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
        transientWrapKeyData = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);

        // 2. Setup EEPROM
        wrappedMasterKey = new byte[16];
        backupWrappedMasterKey = new byte[16];
        pinSalt = new byte[SALT_LEN];
        pukSalt = new byte[SALT_LEN];
        pinHash = new byte[16];
        pukHash = new byte[16];

        // 3. Setup Random & Keys
        RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        rng.generateData(pinSalt, (short)0, SALT_LEN);
        rng.generateData(pukSalt, (short)0, SALT_LEN);
        
        initSecureKeys(rng);

        // 4. Data Buffers
        avatarBuffer = new byte[IMAGE_MAX_SIZE];
        avatar = new byte[IMAGE_MAX_SIZE];
        personalInformation = new byte[1024];

        signature = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
        signatureBuf = JCSystem.makeTransientByteArray((short) (KeyBuilder.LENGTH_RSA_1024 / 8),
                JCSystem.CLEAR_ON_RESET);

        // 5. License Init
        licenseInfo = new byte[LICENSE_MAX_SIZE];
        licenseScores = new byte[MAX_LICENSES];
        licenseStatus = new byte[MAX_LICENSES];
        licenseCount = 0;
        licenseDataLen = 0;
        for (short i = 0; i < MAX_LICENSES; i++) {
            licenseScores[i] = 12; 
            licenseStatus[i] = 0; 
        }
    }

	public void process(APDU apdu) {
		if (selectingApplet()) {
			return;
		}

		byte[] buf = processAPDU(apdu);
		switch (buf[ISO7816.OFFSET_INS]) {
			case INS_VERIFY:
				verify(buf, apdu);
				break;
			case INS_CREATE:
				create(buf, apdu);
				break;
			case INS_GET:
				get(apdu);
				break;
			case INS_UPDATE:
				update(buf, apdu);
				break;
            case INS_LICENSE_SETUP:
                setupLicense(buf, apdu);
                break;
            case INS_LICENSE_GET:
                getLicenseInfo(apdu);
                break;
            case INS_LICENSE_PENALTY:
                penalize(buf, apdu);
                break;
            case INS_LICENSE_RESET_ONE:
                resetOneLicense(buf, apdu);
                break;
			case INS_RESET_PIN_BY_ADMIN:
                resetPinByAdmin(buf, apdu);
                break;
            // -----------------------
			default:
				ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}

	public byte[] processAPDU(APDU apdu) {
		short pointer = 7;
		short byteRead = 0;
		short totalDataLen = 0;
		byte[] buf = apdu.getBuffer();

		// Get Data length in bytes
		// If the second LC byte is not 0x00 => LC has data in 2 byte
		if (buf[ISO7816.OFFSET_LC + 1] != 0x00) {
			dataLen = UtilLC.getLong(buf, (short) (ISO7816.OFFSET_LC));

		} else {
			dataLen = UtilLC.getShort(buf, (short) (ISO7816.OFFSET_LC));
		}

		totalDataLen = dataLen;

		// Padding data bytes array into divisable with 16
		// This will support process avatar image
		short standardLen = (short) (totalDataLen + (16 - (totalDataLen % 16)));

		// Receive data
		byte[] buf_temp = new byte[(short) (standardLen + 8)];
		byteRead = (short) (apdu.setIncomingAndReceive());
		Util.arrayCopy(buf, ISO7816.OFFSET_CLA, buf_temp, (short) 0, (short) 7);
		Util.arrayCopy(buf, ISO7816.OFFSET_EXT_CDATA, buf_temp, pointer, byteRead);
		totalDataLen -= byteRead;
		pointer += byteRead;
		byteRead = apdu.receiveBytes((short) 0);

		while (totalDataLen > 0) {
			Util.arrayCopy(buf, (short) 0, buf_temp, pointer, byteRead);

			pointer += byteRead;
			totalDataLen -= byteRead;

			byteRead = apdu.receiveBytes((short) 0);
		}

		return buf_temp;
	}

	// 00 02 05 07
	private void get(APDU apdu) throws ISOException {
		byte[] buf = apdu.getBuffer();
		if (buf[ISO7816.OFFSET_P1] != CITIZEN_INFORMATION) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}

		switch (buf[ISO7816.OFFSET_P2]) {
			case INFORMATION:
				getInformation(apdu);
				break;
			case AVATAR:
				getAvatar(apdu);
				break;
			case CARD_ID:
				getCardId(apdu);
				break;
			case TRY_REMAINING:
				getTryRemaining(apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	private void update(byte[] buf, APDU apdu) throws ISOException {

		switch (buf[ISO7816.OFFSET_P1]) {
			case CITIZEN_INFORMATION:
				break;
			case PIN:
				updatePin(buf, apdu);
				return;
			case FORGET_PIN:
				forgetPin(buf, apdu);
				return;
			case ACTIVE_CARD:
				activeCard(apdu);
				return;
			case INACTIVE_CARD:
				inActiveCard(apdu);
				return;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}

		byte P2 = buf[ISO7816.OFFSET_P2];
		if (P2 == AVATAR) {
			updateAvatar(buf, apdu);
			return;
		}

		switch (P2) {
			case INFORMATION:
				updateInformation(buf, apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	private void activeCard(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		tryRemaining = retry;
		buf[(short) 0] = tryRemaining;
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void inActiveCard(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		tryRemaining = (short) 0;
		buf[(short) 0] = tryRemaining;
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void updateInformation(byte[] buf, APDU apdu) {
		byte[] apduBuf = apdu.getBuffer();
		if (dataLen == (byte) 0x00) {
			ISOException.throwIt(ISO7816.SW_DATA_INVALID);
		}
		short offset;
		short offsetPin;
		short length;

		JCSystem.beginTransaction();
		Util.arrayFillNonAtomic(personalInformation, (short) 0, informationDataLength, (byte) 0x00);
		length = dataLen;

		// personal information
		offset = (short) ISO7816.OFFSET_EXT_CDATA; // offset C Ext data
		informationDataLength = (short) (length);

		informationDataLength = aes.encode(buf, (short) (offset), (short) (length), masterKey, personalInformation);
		normalizeData(personalInformation, (short) (informationDataLength + 1));

		JCSystem.commitTransaction();

		Util.arrayCopyNonAtomic(buf, (short) (offset), apduBuf, (short) 0, informationDataLength);
		apdu.setOutgoingAndSend((short) 0, informationDataLength);
	}

	private void forgetPin(byte[] buf, APDU apdu) throws ISOException {
		RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
		rng.generateData(pinSalt, (short)0, SALT_LEN);

		byte[] derived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
		pbkdf2.deriveKey(
			PIN_DEFAULT, (short)0, (short)PIN_DEFAULT.length,
			pinSalt, (short)0, SALT_LEN,
			PBKDF2_ITERATIONS,
			derived, (short)0, PIN_DERIVED_LEN
		);
		Util.arrayCopyNonAtomic(derived, (short)0, pin, (short)0, PIN_DERIVED_LEN);
	}

	private void updatePin(byte[] buf, APDU apdu) {
        if (!isValidated) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        
        // Giáº£ sá»­ buf chá»©a PIN Má»šI (vÃ¬ PIN cÅ© Ä‘Ã£ verify xong Ä‘á»ƒ login rá»“i)
        byte offset = ISO7816.OFFSET_EXT_CDATA;
        short length = 6; 

        // 1. Láº¥y Master Key Raw Ä‘ang náº±m trong RAM (do Ä‘Ã£ login)
        byte[] rawKey = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
        masterKey.getKey(rawKey, (short)0);

        // 2. Derive PIN Má»šI
        pbkdf2.deriveKey(buf, offset, length, pinSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);

        // 3. Cáº­p nháº­t Hash má»›i vÃ  Wrapped Key má»›i
        JCSystem.beginTransaction();
        Util.arrayCopy(transientWrapKeyData, (short)0, pinHash, (short)0, (short)16); // LÆ°u Hash
        doAesCipher(transientWrapKeyData, rawKey, wrappedMasterKey, Cipher.MODE_ENCRYPT); // Wrap láº¡i
        JCSystem.commitTransaction();

        // 4. Dá»n dáº¹p
        Util.arrayFillNonAtomic(rawKey, (short)0, (short)16, (byte)0);
    }

	// Input: [PUK (8 bytes)] [NEW PIN (6 bytes)]
    private void resetPinByAdmin(byte[] buf, APDU apdu) {
        short pukOffset = ISO7816.OFFSET_EXT_CDATA;
        short pinOffset = (short)(pukOffset + 8);
        
        if (pukRetry == 0) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);

        // 1. Derive & Verify PUK
        pbkdf2.deriveKey(buf, pukOffset, (short)8, pukSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);
        
        if (Util.arrayCompare(transientWrapKeyData, (short)0, pukHash, (short)0, (short)16) != 0) {
            pukRetry--;
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        pukRetry = PUK_RETRY; // Reset counter

        // 2. DÃ¹ng PUK Key Ä‘á»ƒ giáº£i mÃ£ Báº¢N BACKUP -> Láº¥y Raw Master Key
        byte[] rawKey = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
        doAesCipher(transientWrapKeyData, backupWrappedMasterKey, rawKey, Cipher.MODE_DECRYPT);

        // 3. DÃ¹ng PIN Má»šI Ä‘á»ƒ bá»c láº¡i Raw Master Key -> Táº¡o wrappedMasterKey má»›i cho User
        pbkdf2.deriveKey(buf, pinOffset, (short)6, pinSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);
        
        JCSystem.beginTransaction();
        Util.arrayCopy(transientWrapKeyData, (short)0, pinHash, (short)0, (short)16); // Hash má»›i
        doAesCipher(transientWrapKeyData, rawKey, wrappedMasterKey, Cipher.MODE_ENCRYPT); // Wrap má»›i
        retry = PIN_RETRY; // Má»Ÿ khÃ³a PIN
        JCSystem.commitTransaction();

        Util.arrayFillNonAtomic(rawKey, (short)0, (short)16, (byte)0);
    }

	private void getCardId(APDU apdu) {
		if (cardId[0] == 0x00) {
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
		}

		byte[] buffer = apdu.getBuffer();
		Util.arrayCopyNonAtomic(cardId, (short) 0, buffer, (short) 0, (short) 12);
		apdu.setOutgoingAndSend((short) 0, (short) 12);
	}

	private void getInformation(APDU apdu) {
		informationDataLength = getArrayLen(personalInformation);

		if (informationDataLength == 0)
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);

		byte[] buffer = apdu.getBuffer();
		byte offset;

		offset = (byte) 0x00;

		informationDataLength = aes.decode(personalInformation, (short) 0, (short) informationDataLength, masterKey, buffer,
				(short) 0);

		apdu.setOutgoingAndSend((short) 0, (short) informationDataLength);
	}

	private void normalizeData(byte[] data, short offset) {
		Util.arrayFillNonAtomic(data, offset, (short) (data.length - offset), (byte) 0x00);
	}

	private short getArrayLen(byte[] data) {
		short count = 0;
		for (short i = (short) (data.length - 1); i >= 0; i--) {
			if (data[i] != 0x00) {
				break;
			}
			count++;
		}
		return (short) (((short) data.length) - count);
	}

	private void getAvatar(APDU apdu) {
		if (avatar.length == 0) {
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
		}
		
		short avtSize = aes.decode(avatar, (short) 0, sizeAvatar, masterKey, avatarBuffer, (short) 0);
		avtSize = getArrayLen(avatarBuffer);

		short maxLength = apdu.setOutgoing();
		short length = 0;
		short pointer = 0;

		apdu.setOutgoingLength(avtSize);
		while (avtSize > 0) {
			length = getMin(avtSize, maxLength);
			apdu.sendBytesLong(avatarBuffer, pointer, length);
			avtSize -= length;
			pointer += length;
		}
	}
	
	private short getMin(short lengthOne, short lengthTwo) {
		if (lengthOne <= lengthTwo) {
			return lengthOne;
		}
		return lengthTwo;
	}

	// 00 03 05 09
	private void updateAvatar(byte[] buf, APDU apdu) {
		Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_EXT_CDATA, avatarBuffer, (short) 0, dataLen);
		sizeAvatar = dataLen;
		short paddedAvatar = aes.encode(avatarBuffer, (short) 0, dataLen, masterKey, avatar);
		sizeAvatar = paddedAvatar;
		normalizeData(avatar, paddedAvatar);
	}

	private void verify(byte[] buf, APDU apdu) {
        byte[] bufApdu = apdu.getBuffer();
        byte offset = ISO7816.OFFSET_EXT_CDATA;
        short length = dataLen; //  dï¿½i PIN gi lï¿½n

        if (retry == 0) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);

        // 1. Dn xut PIN nhp vï¿½o -> transientWrapKeyData
        pbkdf2.deriveKey(buf, offset, length, pinSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);

        // 2. So sï¿½nh vi PIN Hash ï¿½ lu
        if (Util.arrayCompare(transientWrapKeyData, (short)0, pinHash, (short)0, (short)16) == 0) {
            // --- PIN ï¿½NG ---
            this.retry = PIN_RETRY;
            this.isValidated = true;

            // QUAN TRNG: M khï¿½a Master Key t EEPROM vï¿½o RAM
            byte[] rawKey = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
            // Gii mï¿½ wrappedMasterKey bng key va derive c
            doAesCipher(transientWrapKeyData, wrappedMasterKey, rawKey, Cipher.MODE_DECRYPT);
            
            // Set vï¿½o object masterKey  cï¿½c hï¿½m khï¿½c (License, Info) s dng
            masterKey.setKey(rawKey, (short)0);
            
            // Xï¿½a vï¿½ng nh tm
            Util.arrayFillNonAtomic(rawKey, (short)0, (short)16, (byte)0);
            return;
        }

        // --- PIN SAI ---
        retry--;
        Util.arrayFillNonAtomic(transientWrapKeyData, (short)0, (short)16, (byte)0); // Xï¿½a key sai
        
        bufApdu[(short) 0] = retry;
        apdu.setOutgoingAndSend((short) 0, (short) 1);
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }
	
	private void getTryRemaining(APDU apdu){
		byte[] buf = apdu.getBuffer();
		buf[(short) 0] = getTryRemaining();
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void create(byte[] buf, APDU apdu) throws ISOException {
		switch (buf[ISO7816.OFFSET_P1]) {
			case CITIZEN_INFORMATION:
				createInformation(buf, apdu);
				break;
			// 00 01 06 00
			case SIGNATURE:
				createSignature(buf, apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	// app --gui du lieu --> ma hoa ---> luu vao the
	public void createInformation(byte[] buf, APDU apdu) throws ISOException {
		try {
			byte[] apduBuf = apdu.getBuffer();
			if (dataLen == (byte) 0x00) {
				ISOException.throwIt(ISO7816.SW_DATA_INVALID);
			}

			short length = dataLen;
			short startOffset = ISO7816.OFFSET_EXT_CDATA;

			short pinLen = 6;
			short dateLen = 10;
			
			short pinOffset = (short) (startOffset + length - pinLen);
			short dateOffset = (short) (pinOffset - dateLen);
			short infoLen = (short) (length - pinLen - dateLen);

			if (infoLen < 0) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);

			JCSystem.beginTransaction();

			RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
			rng.generateData(pinSalt, (short)0, SALT_LEN);

			pbkdf2.deriveKey(buf, pinOffset, pinLen, pinSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);

			// C. LÆ°u Hash PIN Ä‘á»ƒ verify sau nÃ y
			Util.arrayCopy(transientWrapKeyData, (short)0, pinHash, (short)0, (short)16);

			// D. RE-WRAP MASTER KEY
			// Láº¥y Raw Master Key (Ä‘ang náº±m trong RAM tá»« lÃºc Init)
			byte[] rawMasterKey = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
			masterKey.getKey(rawMasterKey, (short)0);

			// MÃ£ hÃ³a Raw Key báº±ng PIN má»›i -> LÆ°u vÃ o EEPROM (wrappedMasterKey)
			doAesCipher(transientWrapKeyData, rawMasterKey, wrappedMasterKey, Cipher.MODE_ENCRYPT);

			// XÃ³a key táº¡m
			Util.arrayFillNonAtomic(rawMasterKey, (short)0, (short)16, (byte)0);
			retry = PIN_RETRY; // Reset sá»‘ láº§n thá»­

			// --- 3. Xá»¬ LÃ NGÃ€Y THÃNG ---
			Util.arrayCopyNonAtomic(buf, dateOffset, createDate, (short) 0, dateLen);

			// --- 4. Xá»¬ LÃ THÃ”NG TIN CÃ NHÃ‚N ---
			// Láº¥y Card ID (12 byte Ä‘áº§u cá»§a Info)
			if (infoLen >= 12) {
				Util.arrayCopyNonAtomic(buf, startOffset, cardId, (short) 0, (short) 12);
			}

			// MÃ£ hÃ³a Info báº±ng Master Key (LÆ°u Ã½ dÃ¹ng masterKey, KHÃ”NG dÃ¹ng key cÅ©)
			informationDataLength = aes.encode(buf, startOffset, infoLen, masterKey, personalInformation);
			normalizeData(personalInformation, (short) (informationDataLength + 1));

			JCSystem.commitTransaction();

			// --- 5. TRáº¢ Vá»€ RSA PUBLIC KEY ---
			KeyPair keyPair = RsaConfig.generateKeyPair();
			privateKey = (RSAPrivateKey) keyPair.getPrivate();
			publicKey = (RSAPublicKey) keyPair.getPublic();

			length = RsaConfig.serializePublicKey(publicKey, apduBuf, (short) 0);
			apdu.setOutgoingAndSend((short) 0, length);

		} catch (ISOException e) {
			throw e;
		} catch (Exception e) {
			ISOException.throwIt((short) 0x6F02);
		}
	}

	public byte getTryRemaining() {
		return tryRemaining;
	}

	private void createSignature(byte[] buffer, APDU apdu) throws ISOException {
		short length = dataLen;

		if (length == (byte) 0x00) {
			ISOException.throwIt(ISO7816.SW_DATA_INVALID);
		}

		signature.init(privateKey, Signature.MODE_SIGN);
		signature.sign(buffer, (short) ISO7816.OFFSET_EXT_CDATA, length, signatureBuf, (short) 0);
		apdu.setOutgoing();
		apdu.setOutgoingLength((short) signatureBuf.length);
		apdu.sendBytesLong(signatureBuf, (short) 0, (short) signatureBuf.length);
	}

	public static void install(byte[] bArray, short bOffset, byte bLength) {
		new CitizenCard().register(bArray, (short) (bOffset + 1), bArray[bOffset]);
	}

    private void setupLicense(byte[] buf, APDU apdu) {
        if (!isValidated) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        
        byte count = buf[ISO7816.OFFSET_P2];
        if (count > MAX_LICENSES) {
            count = MAX_LICENSES;
        }
        
        JCSystem.beginTransaction();
        
        licenseCount = count;
        
        for (byte i = 0; i < MAX_LICENSES; i++) {
            if (i < count) {
                licenseScores[i] = 12;   
                licenseStatus[i] = 0;      
            } else {
                licenseScores[i] = 0; 
                licenseStatus[i] = 0;
            }
        }
        
        Util.arrayFillNonAtomic(licenseInfo, (short)0, LICENSE_MAX_SIZE, (byte)0);
        
        if (dataLen > 0) {
			licenseDataLen = aes.encode(buf, ISO7816.OFFSET_EXT_CDATA, dataLen, masterKey, licenseInfo);
        } else {
            licenseDataLen = 0;
        }
        
        JCSystem.commitTransaction();
        apdu.setOutgoingAndSend((short)0, (short)0);
    }

    private void getLicenseInfo(APDU apdu) {
        if (!isValidated) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        if (licenseCount == 0) {
            ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
        }

        byte[] buf = apdu.getBuffer();
        
        // B1: Gii mï¿½ text ra buffer
        short len = aes.decode(licenseInfo, (short)0, licenseDataLen, masterKey, buf, (short)0);
        
        // B2: Gn metadata vï¿½o sau text
        buf[len] = (byte) 0xFF;               // Kï¿½ t ngn cï¿½ch
        buf[(short)(len + 1)] = licenseCount; // S lng bng
        
        short pointer = (short)(len + 2);
        
        // B3: Gn danh sï¿½ch im vï¿½ trng thï¿½i
        for (byte i = 0; i < licenseCount; i++) {
            buf[pointer] = licenseScores[i];          // im
            buf[(short)(pointer + 1)] = licenseStatus[i]; // Trng thï¿½i
            pointer += 2;
        }
        
        // Gi toï¿½n b d liu v App
        apdu.setOutgoingAndSend((short) 0, pointer);
    }

    private void penalize(byte[] buf, APDU apdu) {
        if (!isValidated) ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        
        byte points = buf[ISO7816.OFFSET_P1];
        byte index = buf[ISO7816.OFFSET_P2];
        
        if (index >= licenseCount) ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        if (licenseStatus[index] == 1) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED); 

        JCSystem.beginTransaction();
        
        if (licenseScores[index] <= points) {
            licenseScores[index] = 0;
            licenseStatus[index] = 1; // Khï¿½a
        } else {
            licenseScores[index] -= points;
        }
        
        JCSystem.commitTransaction();
        
        // --- SA ON Nï¿½Y ---
        // Ly buffer THT ca APDU  ghi phn hi
        byte[] apduBuf = apdu.getBuffer();
        
        apduBuf[0] = licenseScores[index];
        apduBuf[1] = licenseStatus[index];
        
        // Gi 2 byte t buffer tht
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }
    
    private void resetOneLicense(byte[] buf, APDU apdu) {
        if (!isValidated) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        
        byte index = buf[ISO7816.OFFSET_P2];
        if (index >= licenseCount) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }

        JCSystem.beginTransaction();
        licenseScores[index] = 12; // Hi phc 12 im
        licenseStatus[index] = 0;  // M khï¿½a
        JCSystem.commitTransaction();
        
        // Tr v OK
        apdu.setOutgoingAndSend((short)0, (short)0);
    }
    
    private void initSecureKeys(RandomData rng) {
        byte[] rawKey = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
        rng.generateData(rawKey, (short)0, (short)16);

        pbkdf2.deriveKey(PIN_DEFAULT, (short)0, (short)PIN_DEFAULT.length, pinSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);
        Util.arrayCopy(transientWrapKeyData, (short)0, pinHash, (short)0, (short)16); // Lu Hash  verify sau nï¿½y
        // Encrypt RawKey -> wrappedMasterKey
        doAesCipher(transientWrapKeyData, rawKey, wrappedMasterKey, Cipher.MODE_ENCRYPT);

        // C. Wrap bng PUK Default (Backup)
        pbkdf2.deriveKey(PUK_DEFAULT, (short)0, (short)PUK_DEFAULT.length, pukSalt, (short)0, SALT_LEN, PBKDF2_ITERATIONS, transientWrapKeyData, (short)0, (short)16);
        Util.arrayCopy(transientWrapKeyData, (short)0, pukHash, (short)0, (short)16); // Lu Hash PUK
        // Encrypt RawKey -> backupWrappedMasterKey
        doAesCipher(transientWrapKeyData, rawKey, backupWrappedMasterKey, Cipher.MODE_ENCRYPT);

        // D. Np Raw Key vï¿½o masterKey  dï¿½ng ngay
        masterKey.setKey(rawKey, (short)0);

        // E. Xï¿½a d liu tm
        Util.arrayFillNonAtomic(rawKey, (short)0, (short)16, (byte)0);
    }

    // 2. Hï¿½m Helper thc hin AES (Wrap/Unwrap)
    private void doAesCipher(byte[] keyData, byte[] input, byte[] output, byte mode) {
        transientWrapKey.setKey(keyData, (short)0);
        Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        cipher.init(transientWrapKey, mode);
        cipher.doFinal(input, (short)0, (short)16, output, (short)0);
    }
    
    // 3. Hï¿½m Xï¿½a RAM khi rï¿½t th (Rt quan trng)
    public void deselect() {
        masterKey.clearKey();
        transientWrapKey.clearKey();
        isValidated = false;
    }
}
